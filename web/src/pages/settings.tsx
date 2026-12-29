import { useEffect, useState, type FormEvent } from "react"
import { toast } from "sonner"
import {
  DownloadIcon,
  SaveIcon,
  ServerIcon,
  ShieldIcon,
} from "lucide-react"

import { ApiError } from "@/lib/api"
import type { LogLevel, RotationMode, SettingsResponse, UpdateChannel, UpdateSource } from "@/lib/types"
import { getSelectableFixedAccounts, useApp, type SettingsTab } from "@/store/app"
import { useUpdate } from "@/store/update"
import { UpdateStatusCard } from "@/components/update-panel"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSeparator,
  FieldSet,
  FieldTitle,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"

const LOG_LEVEL_ITEMS = [
  { value: "debug", label: "debug" },
  { value: "info", label: "info" },
  { value: "warn", label: "warn" },
  { value: "error", label: "error" },
]

const ROTATION_ITEMS = [
  { value: "urltest", label: "URLTest (lowest latency)" },
  { value: "random", label: "Random (timer rotation)" },
  { value: "roundrobin", label: "RoundRobin (per connection)" },
  { value: "fixed", label: "Fixed (single node)" },
]

const CHANNEL_ITEMS = [
  { value: "stable", label: "stable (SemVer releases)" },
  { value: "dev", label: "dev (rolling master builds)" },
]

const SOURCE_ITEMS = [
  { value: "github", label: "GitHub Direct CDN (default)" },
  { value: "proxy", label: "Self-hosted FireRepoDownloader" },
]

export function SettingsPage() {
  const settings = useApp((s) => s.settings)
  const accounts = useApp((s) => s.accounts)
  const settingsTab = useApp((s) => s.settingsTab)
  const openSettings = useApp((s) => s.openSettings)
  const loadSettings = useApp((s) => s.loadSettings)
  const saveSettings = useApp((s) => s.saveSettings)

  useEffect(() => {
    void loadSettings()
    void useUpdate.getState().loadStatus(true)
  }, [loadSettings])

  return (
    <div className="flex flex-col gap-5">
      <Tabs
        value={settingsTab}
        onValueChange={(v) => openSettings(v as SettingsTab)}
        className="gap-5"
      >
        <TabsList>
          <TabsTrigger value="proxy">
            <ServerIcon />
            Proxy &amp; Routing
          </TabsTrigger>
          <TabsTrigger value="security">
            <ShieldIcon />
            WebUI &amp; Security
          </TabsTrigger>
          <TabsTrigger value="updates">
            <DownloadIcon />
            Software Update
          </TabsTrigger>
        </TabsList>

        <TabsContent value="proxy">
          {settings ? (
            <ProxySettingsForm settings={settings} accounts={accounts} onSave={saveSettings} />
          ) : (
            <Skeleton className="h-96 w-full rounded-xl" />
          )}
        </TabsContent>

        <TabsContent value="security">
          {settings ? (
            <SecuritySettingsForm settings={settings} onSave={saveSettings} />
          ) : (
            <Skeleton className="h-72 w-full rounded-xl" />
          )}
        </TabsContent>

        <TabsContent value="updates">
          <div className="flex flex-col gap-5">
            <UpdateStatusCard />
            {settings ? (
              <UpdatePolicyForm settings={settings} onSave={saveSettings} />
            ) : (
              <Skeleton className="h-72 w-full rounded-xl" />
            )}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function ProxySettingsForm({
  settings,
  accounts,
  onSave,
}: {
  settings: SettingsResponse
  accounts: ReturnType<typeof useApp.getState>["accounts"]
  onSave: ReturnType<typeof useApp.getState>["saveSettings"]
}) {
  const [proxyHost, setProxyHost] = useState(settings.proxy_host)
  const [socksPort, setSocksPort] = useState(String(settings.socks_port))
  const [httpPort, setHttpPort] = useState(String(settings.http_port))
  const [proxyUser, setProxyUser] = useState(settings.proxy_user)
  const [proxyPass, setProxyPass] = useState("")
  const [clearProxyPass, setClearProxyPass] = useState(false)
  const [logLevel, setLogLevel] = useState<LogLevel>(settings.log_level)
  const [rotationMode, setRotationMode] = useState<RotationMode>(settings.rotation_mode)
  const [fixedAccountId, setFixedAccountId] = useState(settings.fixed_account_id || "__auto__")
  const [urltestUrl, setUrltestUrl] = useState(settings.urltest_url)
  const [urltestInterval, setUrltestInterval] = useState(String(settings.urltest_interval))
  const [urltestTolerance, setUrltestTolerance] = useState(String(settings.urltest_tolerance))
  const [randomInterval, setRandomInterval] = useState(String(settings.random_interval))
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setProxyHost(settings.proxy_host)
    setSocksPort(String(settings.socks_port))
    setHttpPort(String(settings.http_port))
    setProxyUser(settings.proxy_user)
    setProxyPass("")
    setClearProxyPass(false)
    setLogLevel(settings.log_level)
    setRotationMode(settings.rotation_mode)
    setFixedAccountId(settings.fixed_account_id || "__auto__")
    setUrltestUrl(settings.urltest_url)
    setUrltestInterval(String(settings.urltest_interval))
    setUrltestTolerance(String(settings.urltest_tolerance))
    setRandomInterval(String(settings.random_interval))
  }, [settings])

  const selectable = getSelectableFixedAccounts(accounts)
  const fixedItems = [
    { value: "__auto__", label: selectable.length > 0 ? "First enabled account" : "No enabled MASQUE accounts" },
    ...selectable.map((a) => ({ value: a.id, label: a.name })),
  ]

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setSaving(true)
    try {
      await onSave(
        {
          proxy_host: proxyHost.trim(),
          socks_port: parseInt(socksPort, 10) || 0,
          http_port: parseInt(httpPort, 10) || 0,
          proxy_user: proxyUser.trim(),
          proxy_pass: proxyPass || undefined,
          clear_proxy_pass: clearProxyPass,
          log_level: logLevel,
          rotation_mode: rotationMode,
          fixed_account_id: fixedAccountId === "__auto__" ? "" : fixedAccountId,
          urltest_url: urltestUrl.trim(),
          urltest_interval: parseInt(urltestInterval, 10) || 300,
          urltest_tolerance: Number(urltestTolerance || 50),
          random_interval: parseInt(randomInterval, 10) || 30,
        },
        true
      )
      setProxyPass("")
      setClearProxyPass(false)
      toast.success("Proxy & routing settings saved — restart engine to apply")
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to save settings")
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={onSubmit}>
      <Card>
        <CardHeader>
          <CardTitle>Proxy Listeners &amp; Balancer</CardTitle>
          <CardDescription>
            Configure SOCKS5/HTTP(Mixed) inbound addresses, optional proxy auth, and node rotation parameters.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <FieldGroup>
            <FieldSet disabled={saving}>
              <FieldLegend variant="label">Inbound Listeners</FieldLegend>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field>
                  <FieldLabel htmlFor="setProxyHost">Proxy Host</FieldLabel>
                  <Input
                    id="setProxyHost"
                    className="font-mono text-xs"
                    value={proxyHost}
                    onChange={(e) => setProxyHost(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setSocksPort">SOCKS5 Port</FieldLabel>
                  <Input
                    id="setSocksPort"
                    type="number"
                    min={0}
                    max={65535}
                    value={socksPort}
                    onChange={(e) => setSocksPort(e.target.value)}
                  />
                  <FieldDescription>Set to 0 to disable.</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="setHttpPort">HTTP/Mixed Port</FieldLabel>
                  <Input
                    id="setHttpPort"
                    type="number"
                    min={0}
                    max={65535}
                    value={httpPort}
                    onChange={(e) => setHttpPort(e.target.value)}
                  />
                  <FieldDescription>Set to 0 to disable.</FieldDescription>
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="setProxyUser">Proxy Username</FieldLabel>
                  <Input
                    id="setProxyUser"
                    placeholder="Leave empty for no auth"
                    value={proxyUser}
                    onChange={(e) => setProxyUser(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setProxyPass">Proxy Password</FieldLabel>
                  <Input
                    id="setProxyPass"
                    type="password"
                    autoComplete="new-password"
                    placeholder={
                      settings.proxy_pass_set && !clearProxyPass
                        ? "Password saved · leave blank to keep"
                        : "Enter new password"
                    }
                    value={proxyPass}
                    disabled={clearProxyPass}
                    onChange={(e) => setProxyPass(e.target.value)}
                  />
                </Field>
              </div>

              {settings.proxy_pass_set && (
                <Field orientation="horizontal">
                  <Checkbox
                    id="clearProxyPass"
                    checked={clearProxyPass}
                    onCheckedChange={(v) => {
                      const next = v === true
                      setClearProxyPass(next)
                      if (next) setProxyPass("")
                    }}
                  />
                  <FieldLabel htmlFor="clearProxyPass" className="font-normal">
                    Clear saved proxy password on save
                  </FieldLabel>
                </Field>
              )}
            </FieldSet>

            <FieldSeparator />

            <FieldSet disabled={saving}>
              <FieldLegend variant="label">Balancer &amp; Logging</FieldLegend>
              <div className="grid gap-4 sm:grid-cols-3">
                <Field>
                  <FieldLabel htmlFor="setLogLevel">Log Level</FieldLabel>
                  <Select
                    items={LOG_LEVEL_ITEMS}
                    value={logLevel}
                    onValueChange={(v) => { if (v !== null) setLogLevel(v as LogLevel) }}
                  >
                    <SelectTrigger id="setLogLevel" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {LOG_LEVEL_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="setRotationMode">Rotation Mode</FieldLabel>
                  <Select
                    items={ROTATION_ITEMS}
                    value={rotationMode}
                    onValueChange={(v) => { if (v !== null) setRotationMode(v as RotationMode) }}
                  >
                    <SelectTrigger id="setRotationMode" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {ROTATION_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="setFixedAccount">Fixed Account</FieldLabel>
                  <Select
                    items={fixedItems}
                    value={fixedAccountId}
                    disabled={selectable.length === 0}
                    onValueChange={(v) => { if (v !== null) setFixedAccountId(v) }}
                  >
                    <SelectTrigger id="setFixedAccount" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {fixedItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="setUrltestUrl">URLTest Probe URL</FieldLabel>
                  <Input
                    id="setUrltestUrl"
                    className="font-mono text-xs"
                    value={urltestUrl}
                    onChange={(e) => setUrltestUrl(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setRandomInterval">Random Interval (s)</FieldLabel>
                  <Input
                    id="setRandomInterval"
                    type="number"
                    min={1}
                    value={randomInterval}
                    onChange={(e) => setRandomInterval(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="setUrltestInterval">URLTest Interval (s)</FieldLabel>
                  <Input
                    id="setUrltestInterval"
                    type="number"
                    min={5}
                    value={urltestInterval}
                    onChange={(e) => setUrltestInterval(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setUrltestTolerance">URLTest Tolerance (ms)</FieldLabel>
                  <Input
                    id="setUrltestTolerance"
                    type="number"
                    min={0}
                    value={urltestTolerance}
                    onChange={(e) => setUrltestTolerance(e.target.value)}
                  />
                </Field>
              </div>
            </FieldSet>
          </FieldGroup>
        </CardContent>
        <CardFooter className="justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            Persisted atomically (0600) to <code className="font-mono">settings.json</code>.
          </span>
          <Button type="submit" size="sm" disabled={saving}>
            {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
            Save Proxy Settings
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

function SecuritySettingsForm({
  settings,
  onSave,
}: {
  settings: SettingsResponse
  onSave: ReturnType<typeof useApp.getState>["saveSettings"]
}) {
  const [webAddr, setWebAddr] = useState(settings.web_addr)
  const [webUser, setWebUser] = useState(settings.web_user)
  const [webPass, setWebPass] = useState("")
  const [clearWebPass, setClearWebPass] = useState(false)
  const [disableClash, setDisableClash] = useState(false)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setWebAddr(settings.web_addr)
    setWebUser(settings.web_user)
    setWebPass("")
    setClearWebPass(false)
    setDisableClash(false)
  }, [settings])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setSaving(true)
    try {
      const nextUser = webUser.trim()
      await onSave(
        {
          web_addr: webAddr.trim(),
          web_user: nextUser,
          web_pass: webPass || undefined,
          clear_web_pass: !nextUser && clearWebPass,
          disable_clash_api: disableClash,
        },
        false
      )
      setWebPass("")
      setClearWebPass(false)
      toast.success("WebUI security settings saved")
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to save security settings")
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={onSubmit}>
      <Card>
        <CardHeader>
          <CardTitle>WebUI Address &amp; Authentication</CardTitle>
          <CardDescription>
            Passwords are never returned by GET endpoints. Leave the password blank to preserve your existing credential.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <FieldGroup>
            <FieldSet disabled={saving}>
              {Boolean(settings.clash_api_port) && (
                <Field orientation="horizontal">
                  <Checkbox id="disableClash" checked={disableClash} onCheckedChange={(v) => setDisableClash(v === true)} />
                  <FieldContent>
                    <FieldLabel htmlFor="disableClash">Remove legacy Clash API settings</FieldLabel>
                    <FieldDescription>
                      MASQUE does not provide a Clash controller. Saving removes the port ({settings.clash_api_port}) and secret.
                      The original settings are backed up in settings.pre-ota.json.
                    </FieldDescription>
                  </FieldContent>
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="setWebAddr">WebUI Listen Address</FieldLabel>
                <Input
                  id="setWebAddr"
                  className="max-w-xs font-mono text-xs"
                  value={webAddr}
                  onChange={(e) => setWebAddr(e.target.value)}
                />
                <FieldDescription>Listen address changes take effect after restarting the process.</FieldDescription>
              </Field>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="setWebUser">WebUI Username</FieldLabel>
                  <Input
                    id="setWebUser"
                    placeholder="Leave empty to disable Basic Auth"
                    value={webUser}
                    onChange={(e) => {
                      setWebUser(e.target.value)
                      if (e.target.value.trim()) setClearWebPass(false)
                    }}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setWebPass">WebUI Password</FieldLabel>
                  <Input
                    id="setWebPass"
                    type="password"
                    autoComplete="new-password"
                    placeholder={
                      settings.web_pass_set && !clearWebPass
                        ? "Password saved · leave blank to keep"
                        : "Enter new password"
                    }
                    value={webPass}
                    disabled={clearWebPass}
                    required={Boolean(webUser.trim()) && !settings.web_pass_set}
                    onChange={(e) => setWebPass(e.target.value)}
                  />
                </Field>
              </div>

              {settings.web_pass_set && !webUser.trim() && (
                <Field orientation="horizontal">
                  <Checkbox
                    id="clearWebPass"
                    checked={clearWebPass}
                    onCheckedChange={(v) => {
                      const next = v === true
                      setClearWebPass(next)
                      if (next) setWebPass("")
                    }}
                  />
                  <FieldLabel htmlFor="clearWebPass" className="font-normal">
                    Clear saved WebUI password on save
                  </FieldLabel>
                </Field>
              )}
            </FieldSet>
          </FieldGroup>
        </CardContent>
        <CardFooter className="justify-between gap-2">
          <Badge variant={settings.web_user ? "success" : "warning"}>
            {settings.web_user ? "Basic Auth active" : "Auth disabled"}
          </Badge>
          <Button type="submit" size="sm" disabled={saving}>
            {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
            Save Security Settings
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

function UpdatePolicyForm({
  settings,
  onSave,
}: {
  settings: SettingsResponse
  onSave: ReturnType<typeof useApp.getState>["saveSettings"]
}) {
  const [enabled, setEnabled] = useState(settings.update.enabled)
  const [channel, setChannel] = useState<UpdateChannel>(settings.update.channel)
  const [source, setSource] = useState<UpdateSource>(settings.update.source)
  const [checkInterval, setCheckInterval] = useState(String(settings.update.check_interval))
  const [proxyUrl, setProxyUrl] = useState(settings.update.proxy_url)
  const [repo, setRepo] = useState(settings.update.repo)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setEnabled(settings.update.enabled)
    setChannel(settings.update.channel)
    setSource(settings.update.source)
    setCheckInterval(String(settings.update.check_interval))
    setProxyUrl(settings.update.proxy_url)
    setRepo(settings.update.repo)
  }, [settings])

  const proxyMissing = source === "proxy" && proxyUrl.trim() === ""

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (proxyMissing) {
      toast.error("Proxy base URL is required when Source is set to Proxy")
      return
    }
    const interval = parseInt(checkInterval, 10)
    if (!Number.isInteger(interval) || interval < 60) {
      toast.error("Check interval must be at least 60 seconds")
      return
    }
    setSaving(true)
    try {
      await onSave(
        {
          update: {
            enabled,
            channel,
            source,
            check_interval: interval,
            proxy_url: proxyUrl.trim(),
            repo: repo.trim(),
          },
        },
        false
      )
      await useUpdate.getState().loadStatus(true)
      toast.success("OTA update policy saved")
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : "Failed to save update policy")
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={onSubmit}>
      <Card>
        <CardHeader>
          <CardTitle>OTA Update Policy</CardTitle>
          <CardDescription>
            Direct GitHub Release CDN is used by default with zero GitHub REST API dependency. Optionally point to a self-hosted FireRepoDownloader proxy.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <FieldGroup>
            <FieldSet disabled={saving}>
              <FieldLabel htmlFor="updEnabled">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldTitle>Automatic background checks</FieldTitle>
                    <FieldDescription>
                      Stable upgrades install automatically. Dev builds and switches from dev to stable wait for confirmation.
                    </FieldDescription>
                  </FieldContent>
                  <Switch
                    id="updEnabled"
                    checked={enabled}
                    onCheckedChange={(v) => setEnabled(v === true)}
                  />
                </Field>
              </FieldLabel>

              <div className="grid gap-4 sm:grid-cols-3">
                <Field>
                  <FieldLabel htmlFor="updChannel">Channel</FieldLabel>
                  <Select
                    items={CHANNEL_ITEMS}
                    value={channel}
                    onValueChange={(v) => { if (v !== null) setChannel(v as UpdateChannel) }}
                  >
                    <SelectTrigger id="updChannel" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {CHANNEL_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="updSource">Source</FieldLabel>
                  <Select
                    items={SOURCE_ITEMS}
                    value={source}
                    onValueChange={(v) => { if (v !== null) setSource(v as UpdateSource) }}
                  >
                    <SelectTrigger id="updSource" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {SOURCE_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="updInterval">Check Interval (s)</FieldLabel>
                  <Input
                    id="updInterval"
                    type="number"
                    min={60}
                    max={604800}
                    value={checkInterval}
                    onChange={(e) => setCheckInterval(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field data-invalid={proxyMissing || undefined}>
                  <FieldLabel htmlFor="updProxyUrl">Proxy Base URL</FieldLabel>
                  <Input
                    id="updProxyUrl"
                    className="font-mono text-xs"
                    placeholder="https://mirror.example.com"
                    value={proxyUrl}
                    aria-invalid={proxyMissing || undefined}
                    onChange={(e) => setProxyUrl(e.target.value)}
                  />
                  <FieldDescription className={proxyMissing ? "text-destructive" : undefined}>
                    {proxyMissing
                      ? "Required when using Proxy source."
                      : "Optional self-hosted FireRepoDownloader URL (leave empty for GitHub CDN)."}
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel htmlFor="updRepo">GitHub Repository</FieldLabel>
                  <Input
                    id="updRepo"
                    className="font-mono text-xs"
                    placeholder="lieyanc/warp-proxies"
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                  />
                </Field>
              </div>
            </FieldSet>
          </FieldGroup>
        </CardContent>
        <CardFooter className="justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            All releases enforce SHA256SUMS + manifest asset binding and optional Ed25519 signature checks.
          </span>
          <Button type="submit" size="sm" disabled={saving || proxyMissing}>
            {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
            Save Update Policy
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

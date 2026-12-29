import assert from "node:assert/strict"
import { registerHooks } from "node:module"
import { beforeEach, test } from "node:test"

// Match the Vite alias when loading the stores directly with Node's TS support.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) {
      return nextResolve(new URL(`../src/${specifier.slice(2)}.ts`, import.meta.url).href, context)
    }
    return nextResolve(specifier, context)
  },
})

const { getSelectableFixedAccounts, useApp } = await import("../src/store/app.ts")
const { useUpdate } = await import("../src/store/update.ts")
const { api } = await import("../src/lib/api.ts")

beforeEach(() => {
  useApp.setState(useApp.getInitialState(), true)
  useUpdate.setState(useUpdate.getInitialState(), true)
})

test("fixed mode lists each enabled MASQUE account in pool order", () => {
  const accounts = [
    { id: "a", protocol: "masque", enabled: true },
    { id: "b", protocol: "masque", enabled: false },
    { id: "c", protocol: "wireguard", enabled: true },
    { id: "d", protocol: "masque", enabled: true },
  ]
  assert.deepEqual(getSelectableFixedAccounts(accounts), [accounts[0], accounts[3]])
  accounts[0].enabled = false
  accounts[2].protocol = "masque"
  assert.deepEqual(getSelectableFixedAccounts(accounts), [accounts[2], accounts[3]])
})

test("unchanged accounts are reused and edits invalidate the list", async (t) => {
  let revision = "a"
  const calls = []
  t.mock.method(globalThis, "fetch", async (path) => {
    calls.push(path)
    if (path === "/api/status") return Response.json({ running: true, accounts_revision: revision })
    if (path === "/api/accounts") return Response.json([{ id: revision }])
    throw new Error("unexpected fetch")
  })
  await useApp.getState().refreshCore()
  const first = useApp.getState()
  await first.refreshCore(true, true)
  assert.deepEqual(calls, ["/api/status", "/api/accounts", "/api/status"])
  assert.equal(useApp.getState().accounts, first.accounts)
  assert.equal(useApp.getState().status, first.status)
  useApp.setState({ ipCache: { a: { ip: "192.0.2.1" } } })
  revision = "b"
  await first.refreshCore(true)
  assert.deepEqual(useApp.getState().accounts, [{ id: "b" }])
  assert.deepEqual(useApp.getState().ipCache, {})
})

test("timer ticks skip in-flight refreshes and stale requests cannot overwrite newer data", async (t) => {
  const delayed = Promise.withResolvers()
  let requests = 0
  let firstSignal
  t.mock.method(globalThis, "fetch", async (path, options) => {
    requests++
    if (requests === 1) {
      firstSignal = options.signal
      return delayed.promise
    }
    return path === "/api/status"
      ? Response.json({ running: true, accounts_revision: "fresh" })
      : Response.json([{ id: "fresh" }])
  })
  const { refreshCore } = useApp.getState()
  const older = refreshCore()
  await refreshCore(true, true)
  assert.equal(requests, 1)
  await refreshCore(true)
  assert.ok(firstSignal.aborted)
  delayed.resolve(Response.json({ running: false, accounts_revision: "old" }))
  await older
  assert.equal(requests, 3)
  assert.equal(useApp.getState().status.running, true)
  assert.equal(useApp.getState().loading, false)
})

test("logout cannot be undone by a late account response", async (t) => {
  const started = Promise.withResolvers()
  const delayed = Promise.withResolvers()
  t.mock.method(globalThis, "fetch", async (path) => {
    if (path === "/api/status") return Response.json({ running: true })
    started.resolve()
    return delayed.promise
  })
  const refresh = useApp.getState().refreshCore()
  await started.promise
  useApp.getState().logout()
  delayed.resolve(Response.json([{ id: "old" }]))
  await refresh
  assert.deepEqual(useApp.getState().accounts, [])
  assert.equal(useApp.getState().status, null)
  assert.equal(useApp.getState().loading, false)
})

test("stale update polls cannot replace a new snapshot", async (t) => {
  const delayed = Promise.withResolvers()
  let count = 0
  t.mock.method(globalThis, "fetch", () => ++count === 1 ? delayed.promise : Promise.resolve(Response.json({ state: "ready" })))
  const slow = useUpdate.getState().loadStatus(true)
  await useUpdate.getState().loadStatus(true)
  delayed.resolve(Response.json({ state: "idle" }))
  await slow
  assert.equal(useUpdate.getState().snapshot.state, "ready")
})

test("HTML returned in place of API data is rejected", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response("<html></html>"))
  await assert.rejects(api("/api/accounts"), /Invalid JSON/)
})

test("a failed restart keeps the saved settings pending until the server applies them", async (t) => {
  let pending = true
  t.mock.method(globalThis, "fetch", async (path) => {
    if (path === "/api/engine/restart") return Response.json({ error: "port in use" }, { status: 500 })
    if (path === "/api/accounts") return Response.json([{ id: "first" }])
    return Response.json({ accounts_revision: "a", pending_restart: pending })
  })
  const { refreshCore, restartEngine } = useApp.getState()
  await refreshCore()
  assert.equal(useApp.getState().pendingRestart, true)
  await restartEngine()
  assert.equal(useApp.getState().restarting, false)
  assert.equal(useApp.getState().pendingRestart, true)
  pending = false
  await refreshCore()
  assert.equal(useApp.getState().pendingRestart, false)
})

test("a stalled response body is canceled at the API deadline", async (t) => {
  t.mock.method(globalThis, "fetch", async (_, { signal }) => ({
    status: 200,
    text: () => new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason), { once: true })
    }),
  }))
  await assert.rejects(api("/api/status", { timeoutMs: 10 }), { name: "AbortError" })
})

test("late settings and version responses cannot undo a newer snapshot or logout", async (t) => {
  const deferred = []
  t.mock.method(globalThis, "fetch", (path, { signal }) => {
    const pending = Promise.withResolvers()
    deferred.push({ ...pending, signal })
    return pending.promise
  })
  const { loadSettings, loadVersion, logout } = useApp.getState()
  const read = () => Promise.all([loadSettings(), loadVersion()])
  const older = read()
  const newest = read()
  deferred[2].resolve(Response.json({ web_user: "new" }))
  deferred[3].resolve(Response.json({ version: "new" }))
  await newest
  deferred[0].resolve(Response.json({ web_user: "old" }))
  deferred[1].resolve(Response.json({ version: "old" }))
  await older
  assert.equal(useApp.getState().settings.web_user, "new")
  assert.equal(useApp.getState().versionInfo.version, "new")

  const pending = read()
  logout()
  deferred[4].resolve(Response.json({ web_user: "old" }))
  deferred[5].resolve(Response.json({ version: "old" }))
  await pending
  assert.ok(deferred[4].signal.aborted && deferred[5].signal.aborted)
  assert.equal(useApp.getState().settings, null)
  assert.equal(useApp.getState().versionInfo, null)
})

test("delayed IP checks cannot repopulate a removed account or a restarted engine", async (t) => {
  const { checkAccountIP, restartEngine, logout } = useApp.getState()
  let pending
  t.mock.method(globalThis, "fetch", (path) =>
    path.endsWith("/ip") ? pending.promise : Promise.resolve(Response.json({ status: "restarted" }))
  )
  for (const invalidate of [() => useApp.setState({ accounts: [] }), restartEngine, logout]) {
    useApp.setState({ accounts: [{ id: "one", enabled: true }] })
    pending = Promise.withResolvers()
    const check = checkAccountIP("one")
    await invalidate()
    pending.resolve(Response.json({ ip: "192.0.2.1" }))
    assert.equal(await check, null)
    assert.deepEqual(useApp.getState().ipCache, {})
  }
  useApp.setState({ accounts: [{ id: "one", enabled: true }] })
  pending = Promise.withResolvers()
  pending.resolve(Response.json({ ip: "192.0.2.1" }))
  assert.equal((await checkAccountIP("one")).ip, "192.0.2.1")
  assert.equal(useApp.getState().ipCache.one.ip, "192.0.2.1")
})

test("a settings save that finishes after logout cannot start new requests", async (t) => {
  const delayed = Promise.withResolvers()
  const requests = []
  t.mock.method(globalThis, "fetch", (path, { signal }) => {
    requests.push({ path, signal })
    return delayed.promise
  })
  const pending = useApp.getState().saveSettings({ socks_port: 1081 })
  useApp.getState().logout()
  delayed.resolve(Response.json({ socks_port: 1081 }))
  await pending
  assert.equal(requests.length, 1)
  assert.ok(requests[0].signal.aborted)
  assert.equal(useApp.getState().settings, null)
  assert.equal(useApp.getState().pendingRestart, false)
})

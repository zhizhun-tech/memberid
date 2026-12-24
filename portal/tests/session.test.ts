import assert from "node:assert/strict"
import { test, type TestContext } from "node:test"
import { setImmediate } from "node:timers/promises"
import { browserAPI } from "../src/bff.ts"
import { watchSession, type Screen } from "../src/session.ts"

const minute = 60_000
function view(left = 240, cap = 1440) {
  return {
    actor: { memberId: "alice", organizationId: "one", displayName: "Alice", platform: false },
    csrf: "view-1",
    serverTime: new Date(0).toISOString(),
    expiresAt: new Date(left * minute).toISOString(),
    absoluteExpiresAt: new Date(cap * minute).toISOString(),
  }
}
function problem(status: number, code: string) {
  return Response.json({ code, status, title: code, requestId: "test" }, { status })
}

function browser(t: TestContext) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_000_000 })
  const navigations: string[] = []
  const window = Object.assign(new EventTarget(), {
    location: { origin: "https://portal.example.test", replace: (url: string) => navigations.push(url) },
    history: { replaceState() {} },
    setTimeout,
    clearTimeout,
  })
  let shielded = false
  const document = Object.assign(new EventTarget(), {
    hidden: false,
    body: {
      toggleAttribute(_name: string, value: boolean) {
        shielded = value
      },
      hasAttribute() {
        return shielded
      },
      removeAttribute() {
        shielded = false
      },
    },
  })
  const calls: Request[] = []
  const mock = {
    respond: () => Promise.resolve(Response.json(view())),
  }
  Object.assign(globalThis, {
    window,
    document,
    HTMLElement: class {},
    fetch(request: Request) {
      calls.push(request)
      return mock.respond()
    },
  })
  let state: Screen
  const controls = watchSession((s) => {
    state = s
  })
  t.after(() => controls.close())
  return {
    mock,
    navigations,
    calls,
    controls,
    focus() {
      window.dispatchEvent(new Event("focus"))
    },
    visibility(hidden: boolean) {
      document.hidden = hidden
      document.dispatchEvent(new Event("visibilitychange"))
    },
    shielded: () => shielded,
    async read() {
      await setImmediate()
      return state
    },
  }
}

test("only explicit foreground use renews and the absolute limit wins", async (t) => {
  const page = browser(t)
  const first = await page.read()
  assert.equal(first.workspace?.session.actor.memberId, "alice")
  assert.equal(page.calls[0].headers.has("X-CSRF-Token"), false)
  page.mock.respond = async () => Response.json(view(5))
  page.focus()
  assert.equal((await page.read()).workspace?.warning, "idle")
  page.visibility(true)
  assert.ok(page.shielded())
  t.mock.timers.tick(minute)
  await page.controls.continueSession()
  assert.equal(page.calls.length, 2)
  page.visibility(false)
  const resumed = await page.read()
  assert.equal(resumed.workspace?.signal, first.workspace?.signal)
  assert.ok(!page.shielded())
  t.mock.timers.tick(minute)
  await page.read()
  assert.equal(page.calls.length, 3)
  assert.ok(page.calls.every((r) => r.method === "GET"))
  page.mock.respond = async () => Response.json(view(5, 5))
  await page.controls.continueSession()
  assert.equal((await page.read()).workspace?.warning, "absolute")
  const request = page.calls.at(-1)!
  assert.equal(request.url, "https://portal.example.test/bff/v1/session/activity")
  assert.equal(request.method, "POST")
  assert.equal(request.body, null)
  for (const r of page.calls.slice(1)) {
    assert.equal(r.cache, "no-store")
    assert.equal(r.redirect, "error")
    assert.equal(r.mode, "same-origin")
    assert.equal(r.credentials, "same-origin")
    assert.equal(r.headers.has("Authorization"), false)
    assert.equal(r.headers.get("X-CSRF-Token"), "view-1")
  }
})

test("a stationary tab warns and expires locally with only one read on resume", async (t) => {
  const page = browser(t)
  const first = await page.read()
  for (let i = 1; i < 240; i++) {
    page.mock.respond = async () =>
      Response.json({ ...view(), serverTime: new Date(i * minute).toISOString() })
    if (i === 10) page.visibility(true)
    t.mock.timers.tick(minute)
    if (i === 10) {
      page.visibility(false)
      page.focus()
    }
    const current = await page.read()
    assert.equal(current.gate, undefined)
    assert.equal(current.workspace?.signal, first.workspace?.signal)
    assert.equal(current.workspace?.warning, i >= 235 ? "idle" : undefined)
    assert.ok(!page.shielded())
  }
  assert.equal(page.calls.length, 2)
  t.mock.timers.tick(minute)
  assert.equal((await page.read()).gate, "expired")
  assert.ok(first.workspace?.signal.aborted)
  assert.equal(page.calls.length, 2)
  for (const request of page.calls.slice(1)) {
    assert.equal(request.method, "GET")
    assert.equal(request.headers.get("X-CSRF-Token"), "view-1")
  }
})

test("passing 75 seconds and token expiry never polls or interrupts editing", async (t) => {
  const page = browser(t)
  const before = await page.read()
  for (const delay of [75_001, 10 * minute, 60 * minute]) {
    t.mock.timers.tick(delay)
    const state = await page.read()
    assert.equal(state.workspace?.signal, before.workspace?.signal)
    assert.equal(state.gate, undefined)
    assert.equal(page.shielded(), false)
    assert.equal(page.calls.length, 1)
  }
  page.mock.respond = async () => problem(401, "sign_in_required")
  page.focus()
  page.focus()
  assert.equal((await page.read()).gate, "expired")
  assert.equal(page.calls.length, 2)
  assert.ok(before.workspace?.signal.aborted)
})

test("absolute warning takes precedence without a network or activity request", async (t) => {
  const page = browser(t)
  await page.read()
  page.mock.respond = async () => Response.json(view(6, 7))
  page.focus()
  const before = await page.read()
  t.mock.timers.tick(minute)
  assert.equal((await page.read()).workspace?.warning, "idle")
  t.mock.timers.tick(minute)
  assert.equal((await page.read()).workspace?.warning, "absolute")
  t.mock.timers.tick(4 * minute)
  assert.equal((await page.read()).gate, "expired")
  assert.ok(before.workspace?.signal.aborted)
  assert.equal(page.calls.length, 2)
})

test("a clock rollback cannot give a stationary view a longer budget", async (t) => {
  let monotonic = 0
  t.mock.method(performance, "now", () => monotonic)
  const page = browser(t)
  await page.read()
  // Only 235 wall-clock minutes pass while the monotonic clock advances four hours.
  monotonic = 240 * minute
  t.mock.timers.tick(235 * minute)
  assert.equal((await page.read()).gate, "expired")
  assert.equal(page.calls.length, 1)
})

test("a local warning never lifts a cross-tab verification shield", async (t) => {
  const page = browser(t)
  await page.read()
  const pending = Promise.withResolvers<Response>()
  page.mock.respond = () => pending.promise
  const channel = new BroadcastChannel("memberid-admin-portal")
  t.after(() => channel.close())
  channel.postMessage("verify")
  for (let attempt = 0; attempt < 20 && !page.shielded(); attempt++) await setImmediate()
  assert.ok(page.shielded())
  t.mock.timers.tick(235 * minute)
  assert.ok(page.shielded())
  pending.resolve(problem(401, "sign_in_required"))
  assert.equal((await page.read()).gate, "expired")
  assert.equal(page.calls.length, 2)
})

test("an outage hides the workspace and recovery only repeats the read", async (t) => {
  const page = browser(t)
  const before = await page.read()
  page.mock.respond = async () => problem(503, "unavailable")
  await page.controls.continueSession()
  assert.equal((await page.read()).gate, "unavailable")
  assert.ok(page.shielded())
  page.mock.respond = async () => Response.json(view())
  page.controls.retry()
  const after = await page.read()
  assert.equal(after.workspace?.signal, before.workspace?.signal)
  assert.equal(page.calls.at(-1)?.method, "GET")
  assert.ok(!page.shielded())
})

test("a stale tab tears down its workspace before navigating to a clean home", async (t) => {
  const page = browser(t)
  const before = await page.read()
  page.mock.respond = async () => problem(403, "invalid_csrf")
  page.focus()
  const stale = await page.read()
  assert.equal(stale.gate, "stale")
  assert.ok(before.workspace?.signal.aborted)
  assert.equal(stale.workspace, undefined)
  assert.equal(stale.canSignOut, false)
  assert.deepEqual(page.navigations, ["/?accountChanged=1"])
  page.focus()
  assert.equal(page.calls.length, 2)
})

test("self-revocation can discard the workspace even when the grant is already gone", async (t) => {
  const page = browser(t)
  const before = await page.read()
  page.mock.respond = async () => problem(401, "unauthorized")
  await before.workspace!.signOut()
  const result = await page.read()
  assert.ok(before.workspace!.signal.aborted)
  assert.equal(result.gate, "signedOut")
  assert.equal(result.workspace, undefined)
  assert.equal(page.calls.at(-1)?.url, "https://portal.example.test/bff/v1/logout")
})

test("a denied administrator can still sign out locally", async (t) => {
  const page = browser(t)
  await page.read()
  page.mock.respond = async () => problem(403, "forbidden")
  page.focus()
  const denied = await page.read()
  assert.equal(denied.gate, "forbidden")
  assert.equal(denied.workspace, undefined)
  assert.ok(denied.canSignOut)
  page.mock.respond = async () => new Response(null, { status: 204 })
  await page.controls.signOut()
  assert.equal((await page.read()).gate, "signedOut")
  const request = page.calls.at(-1)!
  assert.equal(request.url, "https://portal.example.test/bff/v1/logout")
  assert.equal(request.headers.get("X-CSRF-Token"), "view-1")
})

test("late replies cannot restore the page after an uncertain sign-out", async (t) => {
  const page = browser(t)
  const before = await page.read()
  const pending = Promise.withResolvers<Response>()
  page.mock.respond = () => pending.promise
  page.focus()
  page.mock.respond = async () => {
    throw Error("offline")
  }
  await page.controls.signOut()
  pending.resolve(Response.json(view()))
  assert.equal((await page.read()).gate, "logoutFailed")
  assert.ok(before.workspace?.signal.aborted)
  page.focus()
  t.mock.timers.tick(minute)
  await page.read()
  assert.deepEqual(
    page.calls.map((r) => r.method),
    ["GET", "GET", "POST"]
  )
})

test("a delayed success cannot unlock expired data", async (t) => {
  const page = browser(t)
  await page.read()
  const pending = Promise.withResolvers<Response>()
  page.mock.respond = () => pending.promise
  page.focus()
  t.mock.timers.tick(1001)
  pending.resolve(Response.json(view(1 / 60)))
  assert.equal((await page.read()).gate, "expired")
  assert.equal((await page.read()).workspace, undefined)
})

test("a slow check cannot leave the page visible beyond its last deadline", async (t) => {
  const page = browser(t)
  await page.read()
  page.mock.respond = async () => Response.json(view(5 / 60))
  page.focus()
  await page.read()
  const pending = Promise.withResolvers<Response>()
  page.mock.respond = () => pending.promise
  page.focus()
  t.mock.timers.tick(5001)
  assert.ok(page.shielded())
  pending.resolve(problem(401, "sign_in_required"))
  assert.equal((await page.read()).gate, "expired")
})

test("a reply started before the tab was hidden cannot reveal an old identity", async (t) => {
  const page = browser(t)
  const before = await page.read()
  const pending = Promise.withResolvers<Response>()
  page.mock.respond = () => pending.promise
  page.focus()
  page.visibility(true)
  assert.ok(page.calls.at(-1)?.signal.aborted)
  pending.resolve(Response.json(view()))
  assert.equal((await page.read()).gate, "checking")
  assert.ok(page.shielded())
  page.mock.respond = async () => Response.json({ ...view(), csrf: "view-2" })
  page.visibility(false)
  assert.equal((await page.read()).gate, "stale")
  assert.ok(before.workspace?.signal.aborted)
  assert.equal(page.calls.at(-1)?.headers.get("X-CSRF-Token"), "view-1")
})

test("an old write checks the view without replay or changing the request actor", async (t) => {
  const page = browser(t)
  const { workspace } = await page.read()
  page.mock.respond = async () => problem(403, "invalid_csrf")
  await browserAPI().link(workspace!.session.csrf, workspace!.signal)
  await page.read()
  assert.deepEqual(page.calls.map((r) => r.method), ["GET", "POST", "GET"])
  assert.equal(page.calls.at(-1)?.headers.get("X-CSRF-Token"), "view-1")
  assert.ok(workspace!.signal.aborted)
  assert.ok(page.shielded())
  assert.deepEqual(page.navigations, ["/?accountChanged=1"])
})

test("account choice uses the list binding and broadcasts only a check", async (t) => {
  const page = browser(t)
  const { workspace } = await page.read()
  const api = browserAPI()
  page.mock.respond = async () => Response.json({ csrf: "choices", items: [] })
  const accounts = await api.accounts(workspace!.signal)
  page.mock.respond = async () => problem(403, "ineligible_identity")
  const select = () => api.activate(accounts.data!.csrf, workspace!.signal, "bob")
  assert.equal((await select()).response.status, 403)
  assert.equal((await page.read()).workspace, workspace)
  assert.equal(page.navigations.length, 0)
  const channel = new BroadcastChannel("memberid-admin-portal")
  t.after(() => channel.close())
  const notice = Promise.withResolvers<unknown>()
  channel.onmessage = (event) => notice.resolve(event.data)
  page.mock.respond = async () => new Response(null, { status: 204 })
  assert.equal((await select()).response.status, 204)
  const request = page.calls.at(-1)!
  assert.equal(request.url, "https://portal.example.test/bff/v1/accounts/switch")
  assert.equal(request.headers.get("X-CSRF-Token"), "choices")
  assert.deepEqual(await request.json(), { memberId: "bob" })
  page.controls.switched()
  assert.ok(workspace!.signal.aborted)
  assert.deepEqual(page.navigations, ["/?accountChanged=1"])
  assert.equal(await notice.promise, "verify")
})

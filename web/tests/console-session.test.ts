import assert from "node:assert/strict"
import { test, type TestContext } from "node:test"
import { watchSession, type SessionState } from "../src/console-session.ts"
import { RequestError } from "../src/request-error.ts"
import {
  ImpactRequired,
  impactHeader,
  describeImpact,
  administratorWarnings,
  type AdministratorImpact,
} from "../src/administrator-impact.ts"
import {
  confirmationEvent,
  confirmAction,
  type PendingAction,
} from "../src/confirmation.ts"

const minute = 60_000
function view(left = 4 * 60, cap = 24 * 60) {
  return {
    actor: { memberId: "alice" },
    csrf: "first",
    serverTime: new Date(0).toISOString(),
    expiresAt: new Date(left * minute).toISOString(),
    absoluteExpiresAt: new Date(cap * minute).toISOString(),
  }
}

function page(
  t: TestContext,
  response: (path: string, init?: RequestInit) => unknown
) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_000_000 })
  const classes = new Set<string>()
  const body = {
    inert: false,
    classList: {
      add: (c: string) => classes.add(c),
      remove: (c: string) => classes.delete(c),
      contains: (c: string) => classes.has(c),
    },
  }
  const window = Object.assign(new EventTarget(), {
    setTimeout,
    clearTimeout,
    location: {
      replace: (url: string) => {
        redirect = url
      },
    },
  })
  let redirect = ""
  Object.assign(globalThis, {
    window,
    document: Object.assign(new EventTarget(), { body, hidden: false }),
    HTMLElement: class {},
  })
  const calls: string[] = []
  let state: SessionState
  const stop = watchSession(
    async <T>(path: string, init?: RequestInit) => {
      calls.push((init?.method ?? "GET") + " " + path)
      if (path === "/api/session/activity")
        assert.equal(new Headers(init?.headers).get("X-CSRF-Token"), "first")
      return response(path, init) as T
    },
    (value) => {
      state = value
    }
  )
  t.after(() => {
    stop()
    for (const key of ["window", "document", "HTMLElement"])
      Reflect.deleteProperty(globalThis, key)
  })
  return {
    calls,
    body,
    redirect: () => redirect,
    focus: () => window.dispatchEvent(new Event("focus")),
    state: async () => {
      await new Promise<void>((done) => setImmediate(done))
      return state
    },
  }
}

test("checks never renew, Continue posts once and the absolute cap wins", async (t) => {
  let reply = view(6)
  const p = page(t, () => reply)
  const first = await p.state()
  assert.equal(first.status, "active")
  p.focus()
  await p.state()
  reply = view(5)
  t.mock.timers.tick(minute)
  const notice = await p.state()
  assert.equal(notice.status, "active")
  assert.equal(notice.session, first.session)
  assert.equal(notice.warning, "idle")
  reply = view(4, 4)
  await notice.continueSession()
  const capped = await p.state()
  assert.equal(capped.status, "active")
  assert.equal(capped.warning, "absolute")
  assert.deepEqual(p.calls, [
    "GET /api/session",
    "GET /api/session",
    "GET /api/session",
    "POST /api/session/activity",
  ])
})

test("a superseded session response cannot restore an expired page", async (t) => {
  const delayed = Promise.withResolvers<ReturnType<typeof view>>()
  let calls = 0
  const p = page(t, () => {
    if (++calls === 1) return view()
    if (calls === 2) return delayed.promise
    throw new RequestError(401, "expired", "sign_in_required")
  })
  const first = await p.state()
  assert.equal(first.status, "active")
  p.focus()
  p.focus()
  assert.deepEqual(await p.state(), { status: "signedOut", expired: true })
  delayed.resolve(view())
  assert.equal((await p.state()).status, "signedOut")
  await assert.rejects(
    first.session.request("/api/members", { method: "POST" })
  )
  assert.equal(calls, 3)
})

test("an uncertain mutation is never replayed on retry, even after an identity change", async (t) => {
  let calls = 0
  const p = page(t, () => {
    if (++calls === 1) return view()
    if (calls === 2) throw new TypeError("network unavailable")
    return { ...view(), csrf: "next", actor: { memberId: "bob" } }
  })
  const first = await p.state()
  assert.equal(first.status, "active")
  await assert.rejects(
    first.session.request("/api/members", { method: "POST" })
  )
  const outage = await p.state()
  assert.equal(outage.status, "unavailable")
  outage.retry()
  assert.equal((await p.state()).status, "checking")
  assert.equal(p.redirect(), "/")
  assert.deepEqual(p.calls, [
    "GET /api/session",
    "POST /api/members",
    "GET /api/session",
  ])
})

test("a manual access preview preserves the session and requires a second submission", async (t) => {
  const impact: AdministratorImpact = {
    confirmation: "review",
    affectedMembers: 2,
    losesOwnAccess: true,
    losesLastAdministrator: true,
    remainingAdministrators: 0,
    recovery: "installation_operator",
  }
  const p = page(t, (path, init) => {
    if (path === "/api/session") return view()
    const headers = new Headers(init?.headers)
    if (!headers.has("MemberID-Confirm-Impact"))
      throw new ImpactRequired(impact)
    assert.equal(headers.get("MemberID-Confirm-Impact"), impact.confirmation)
    assert.equal(headers.get("X-CSRF-Token"), "first")
    return { saved: true }
  })
  const first = await p.state()
  assert.equal(first.status, "active")
  const submit = (value?: AdministratorImpact) =>
    first.session.request("/api/organizations/system/providers/dingtalk/id", {
      method: "PUT",
      headers: impactHeader(value),
    })
  await assert.rejects(submit(), ImpactRequired)
  assert.equal((await p.state()).status, "active")
  assert.equal(p.calls.length, 2)
  assert.match(
    describeImpact(impact),
    /2 名成员.*失去当前.*最后一名.*平台管理员.*安装运维/
  )
  assert.match(
    administratorWarnings({
      available: 0,
      recovery: "platform_administrator",
      warnings: ["no_administrator"],
    }),
    /平台管理员任命/
  )
  assert.deepEqual(await submit(impact), { saved: true })
})

for (const outcome of ["same", "switched", "expired"]) {
  test(`confirmation after returning to the ${outcome} session`, async (t) => {
    let returned = false
    let confirmed = 0
    const p = page(t, async (path, init) => {
      if (path === "/api/session") {
        if (returned && outcome === "expired")
          throw new RequestError(401, "Expired", "sign_in_required")
        if (returned && outcome === "switched")
          return { ...view(), csrf: "next", actor: { memberId: "bob" } }
        return view()
      }
      const request = await confirmAction(path, init!, {
        authorizationUrl: "https://issuer.example.test/oauth/authorize",
        state: "confirm." + "a".repeat(43),
      })
      confirmed++
      return request.body
    })
    const first = await p.state()
    assert.equal(first.status, "active")
    let action: PendingAction
    window.addEventListener(confirmationEvent, (event) => {
      event.preventDefault()
      action = (event as CustomEvent<PendingAction>).detail
    })
    const body = JSON.stringify({ enabled: true })
    const submit = first.session.request("/api/members/alice/administrator", {
      method: "PUT",
      body,
    })
    assert.equal(action!.csrf, "first")
    returned = true
    p.focus()
    const current = await p.state()
    assert.equal(confirmed, 0)
    action!.finish(true)
    if (outcome === "same") {
      assert.equal(current.status, "active")
      assert.equal(current.session, first.session)
      assert.equal(await submit, body)
      assert.equal(confirmed, 1)
    } else {
      await assert.rejects(submit, { name: "AbortError" })
      assert.equal(confirmed, 0)
    }
  })
}

test("after sleep a delayed positive check cannot unlock an expired view", async (t) => {
  const delayed = Promise.withResolvers<ReturnType<typeof view>>()
  let calls = 0
  const p = page(t, () => {
    if (++calls === 1) return view(1)
    if (calls === 2) return delayed.promise
    throw new RequestError(503, "unavailable", "session_unavailable")
  })
  await p.state()
  t.mock.timers.tick(minute)
  assert.equal(p.body.inert, true)
  t.mock.timers.tick(minute)
  delayed.resolve(view(1))
  await p.state()
  assert.equal(p.body.inert, true)
  t.mock.timers.tick(250)
  assert.equal((await p.state()).status, "unavailable")
  assert.equal(p.body.inert, false)
  assert.equal(p.calls.length, 3)
})

test("resuming before idle expiry still waits for a new check after missed polls", async (t) => {
  const delayed = Promise.withResolvers<ReturnType<typeof view>>()
  let initial = true
  const p = page(t, () => (initial ? view() : delayed.promise))
  const first = await p.state()
  assert.equal(first.status, "active")
  initial = false
  t.mock.timers.setTime(Date.now() + 10 * minute)
  p.focus()
  assert.equal(p.body.inert, true)
  delayed.resolve(view(230))
  const current = await p.state()
  assert.equal(current.status, "active")
  assert.equal(p.body.inert, false)
  assert.equal(current.session, first.session)
  assert.deepEqual(p.calls, ["GET /api/session", "GET /api/session"])
})

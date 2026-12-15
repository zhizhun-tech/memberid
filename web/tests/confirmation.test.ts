import assert from "node:assert/strict"
import { once } from "node:events"
import { test } from "node:test"
import {
  confirmationEvent,
  confirmAction,
  notifyInitiator,
  type PendingAction,
} from "../src/confirmation.ts"

const challenge = {
  state: "confirm." + "a".repeat(43),
  authorizationUrl: "https://issuer.example.test/oauth/authorize",
}
const path = "/api/organizations/example/providers/feishu"
const init = {
  method: "POST",
  headers: { "X-CSRF-Token": "original" },
  body: JSON.stringify({
    displayName: "Example provider",
    clientSecret: "private test input",
  }),
}

function listen() {
  const events = new EventTarget()
  Object.defineProperty(globalThis, "window", {
    value: events,
    configurable: true,
  })
  let action: PendingAction
  events.addEventListener(confirmationEvent, (event) => {
    event.preventDefault()
    action = (event as CustomEvent<PendingAction>).detail
  })
  const pending = confirmAction(path, init, challenge)
  return { action: action!, pending }
}

test("a callback only signals its own tab and does not submit a form", async (t) => {
  t.after(() => Reflect.deleteProperty(globalThis, "window"))
  const channel = new BroadcastChannel(challenge.state)
  t.after(() => channel.close())
  const { action, pending } = listen()
  assert.equal(action.target, "Example provider")
  assert.equal(action.csrf, "original")
  assert.doesNotMatch(JSON.stringify(action), /private test input/)
  let completed = false
  void pending.then(() => {
    completed = true
  })
  const signal = once(channel, "message", { signal: AbortSignal.timeout(2000) })
  assert.equal(notifyInitiator("#verified.wrong"), false)
  notifyInitiator("#failed.confirm." + "b".repeat(43))
  assert.equal(notifyInitiator("#verified." + challenge.state), true)
  assert.equal((await signal)[0].data, "verified")
  assert.equal(completed, false)
  action.finish(true)
  const confirmed = await pending
  assert.equal(confirmed.headers.get("X-Console-Confirmation"), challenge.state)
  assert.equal(confirmed.headers.get("X-CSRF-Token"), "original")
  assert.equal(confirmed.body, init.body)
})

test("cancellation sends only the pending state under the original session", async (t) => {
  t.after(() => Reflect.deleteProperty(globalThis, "window"))
  const cancel = t.mock.method(globalThis, "fetch", async () => new Response())
  const { action, pending } = listen()
  action.finish(false)
  await assert.rejects(pending, { code: "confirmation_cancelled" })
  assert.equal(cancel.mock.callCount(), 1)
  const [url, options] = cancel.mock.calls[0].arguments
  assert.equal(url, "/api/cancel-confirmation")
  assert.equal(options.method, "POST")
  assert.equal(options.headers["X-CSRF-Token"], "original")
  assert.deepEqual(JSON.parse(options.body), { state: challenge.state })
})

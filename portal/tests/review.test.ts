import assert from "node:assert/strict"
import { test } from "node:test"
import { browserAPI } from "../src/bff.ts"

test("a challenged assignment waits for explicit resubmission and never retries a lost reply", async () => {
  const origin = "https://portal.example.test"
  const calls: Request[] = []
  const verification = { state: "action.EXAMPLE", authorizationUrl: "https://id.example.test/" }
  Object.assign(globalThis, {
    window: { location: { origin } },
    fetch: async (request: Request) => {
      calls.push(request)
      if (calls.length === 1) {
        return Response.json({ code: "insufficient_user_authentication", verification }, { status: 401 })
      }
      if (calls.length === 2) throw new Error("Lost response")
      return new Response(null, { status: 204 })
    },
  })
  const api = browserAPI()
  const path = { organizationId: "one", memberId: "two" }
  const signal = new AbortController().signal
  const challenge = await api.assign("current", signal, path, false, {})
  assert.deepEqual(challenge?.verification, verification)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].headers.has("X-Portal-Confirmation"), false)
  const { state } = verification
  await assert.rejects(api.assign("current", signal, path, false, { state }), /Lost response/)
  assert.equal(calls.length, 2)
  assert.equal(calls[1].method, "PUT")
  assert.equal(calls[1].url, origin + "/bff/v1/organizations/one/members/two/administrator")
  assert.equal(calls[1].headers.get("X-Portal-Confirmation"), state)
  assert.equal(calls[1].headers.get("X-CSRF-Token"), "current")
  assert.equal(await calls[1].text(), await calls[0].text())
  await assert.rejects(api.assign("current", signal, path, false, {}), /Unconfirmed assignment/)
  assert.equal(calls.length, 3)
  await api.cancelConfirmation("current", signal, state)
  assert.equal(calls.length, 4)
  assert.equal(calls[3].url, origin + "/bff/v1/cancel-confirmation")
  assert.deepEqual(await calls[3].json(), { state })
})

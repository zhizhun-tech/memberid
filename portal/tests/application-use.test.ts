import assert from "node:assert/strict"
import test from "node:test"

test("group visibility retains the reviewed activation across a conflict", async () => {
  const calls: Request[] = []
  const origin = "https://portal.example.test"
  Object.assign(globalThis, {
    window: { location: { origin } },
    fetch: async (request: Request) => {
      calls.push(request)
      return Response.json({ status: 409, code: "conflict" }, { status: 409 })
    },
  })
  const { putGroupVisibility } = await import("../src/applications/uses.ts")
  const body = { activationId: "", revision: 9, groupIds: [] }
  const signal = new AbortController().signal
  const result = await putGroupVisibility("owner", "app", body)("view", signal, { state: "action.EXAMPLE" })
  assert.equal(result.error?.status, 409)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, origin + "/bff/v1/organizations/owner/oidc-applications/app/group-visibility")
  assert.equal(calls[0].headers.get("X-Portal-Confirmation"), "action.EXAMPLE")
  assert.deepEqual(await calls[0].json(), body)
})

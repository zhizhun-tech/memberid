import assert from "node:assert/strict"
import { test } from "node:test"
import { registrationError } from "../src/applications/registration-values.ts"

test("backend registrations need no redirect and never opt into login renewal", () => {
  const rules = {
    items: [],
    organizations: [],
    issuer: "https://id.example.test",
    allowLoopbackHttpForOtherUrls: false,
    allowLoopbackHttpRegistration: false,
  }
  const input = { displayName: "Directory", clientCredentials: true }
  assert.equal(registrationError(input, rules), "")
  assert.ok(registrationError({ ...input, refresh: true }, rules))
  assert.ok(registrationError({ ...input, sessionRefresh: true }, rules))
  assert.ok(registrationError({ ...input, clientCredentials: false }, rules))
  const old = "http://127.0.0.1:8080/"
  assert.ok(registrationError({ ...input, redirectUris: [old] }, rules))
  assert.equal(registrationError({ ...input, redirectUris: [old] }, rules, [old]), "")
  assert.ok(registrationError({ ...input, redirectUris: ["https://*.example.test/"] }, rules))
})

test("rotation targets one reviewed revision and never retries a lost reply", async () => {
  const origin = "https://portal.example.test"
  const calls: Request[] = []
  Object.assign(globalThis, {
    window: { location: { origin } },
    fetch: async (request: Request) => {
      calls.push(request)
      if (calls.length === 1) return Response.json({ code: "conflict", status: 409 }, { status: 409 })
      throw new Error("Lost response")
    },
  })
  const { rotateOwnedOIDCSecret } = await import("../src/applications/registration.ts")
  const write = rotateOwnedOIDCSecret("owner", "client", { expectedRevision: 7 })
  const signal = new AbortController().signal
  assert.equal((await write("view", signal, {})).error?.status, 409)
  assert.equal(calls.length, 1)
  await assert.rejects(write("view", signal, { state: "action.EXAMPLE" }), /Lost response/)
  assert.equal(calls.length, 2)
  assert.equal(calls[1].method, "POST")
  assert.equal(calls[1].url, origin + "/bff/v1/organizations/owner/oidc-applications/client/rotate-secret")
  assert.equal(calls[1].headers.get("X-Portal-Confirmation"), "action.EXAMPLE")
  assert.equal(calls[1].headers.get("Authorization"), null)
  assert.equal(calls[1].headers.get("X-CSRF-Token"), "view")
  assert.deepEqual(await calls[1].json(), { expectedRevision: 7 })
})

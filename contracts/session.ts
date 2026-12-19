import assert from "node:assert/strict"
import createClient from "openapi-fetch"
import type { paths } from "./generated/bff.js"

// The Node fixture supplies the synthetic cookie a browser would attach.
const api = createClient<paths>({ baseUrl: process.argv[2] })
const denied = await api.GET("/bff/v1/session")
assert.equal(denied.response.status, 401)
assert.equal(denied.response.headers.get("content-type"), "application/problem+json")
assert.equal(denied.error?.code, "sign_in_required")

const { response, data } = await api.GET("/bff/v1/session", {
  headers: { Cookie: "__Host-memberid-admin=fixture" },
})
assert.equal(response.status, 200)
assert.equal(response.headers.get("cache-control"), "no-store")
assert.ok(data)
assert.deepEqual(data, {
  actor: {
    memberId: "22222222-2222-4222-8222-222222222222",
    organizationId: "11111111-1111-4111-8111-111111111111",
    displayName: "Alex",
    platform: false,
  },
  csrf: "fixture",
  serverTime: "2030-01-01T00:00:00Z",
  expiresAt: "2030-01-01T04:00:00Z",
  absoluteExpiresAt: "2030-01-02T00:00:00Z",
})

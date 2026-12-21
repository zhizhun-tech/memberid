import assert from "node:assert/strict"
import { createHash, generateKeyPairSync } from "node:crypto"
import test from "node:test"
import { fingerprint, keyActions, reviewsStillCurrent, routeStatus, selectedGrantReviews, usable } from "../src/applications/service-values.ts"
import type { Models } from "../src/applications/transport.ts"

test("batch confirmation keeps the exact eligible selection across pages and reauthentication", () => {
  const rows: Models["ServiceGrantBatchRow"][] = Array.from({ length: 100 }, (_, i) =>
    ({ clientId: String(i), status: "ready", review: "review-" + i }))
  rows[2] = { clientId: "2", status: "individual" }
  const selected = selectedGrantReviews(rows, ["0", "2", "99", "100"])
  assert.deepEqual(selected, { "0": "review-0", "99": "review-99" })
  rows[1].review = "another approval"
  assert.equal(reviewsStillCurrent(rows, selected), true)
  assert.equal(reviewsStillCurrent(rows.slice(1), selected), false)
  rows[99].review = "new version"
  assert.equal(reviewsStillCurrent(rows, selected), false)
})

test("distinguish withdrawn trust, credential loss and pending approval", () => {
  const route: Models["ServiceRoute"] = {
    clientId: "client", clientName: "Host", controllerId: "org", bindingId: "binding",
    enabled: false, credential: "secret", permissions: [],
  }
  assert.equal(routeStatus(route), "托管未生效")
  assert.equal(usable(route), false)
  route.enabled = true
  assert.equal(routeStatus(route), "待批准 API 权限")
  route.permissions.push({ resourceId: "api", resourceUri: "https://api.example.test", scope: "read" })
  assert.equal(routeStatus(route), "已授权")
  route.credential = "expired"
  assert.equal(routeStatus(route), "无有效密钥")
  assert.equal(usable(route), false)
  route.credential = "missing"
  assert.equal(routeStatus(route), "未登记公钥")
})

test("only a live overlap can be cancelled", () => {
  const item: Models["ServiceKeyReview"] = {
    clientId: "client", organizationId: "org", displayName: "Installation",
    available: true, method: "private_key_jwt", directIdentities: 0, trustedAccounts: 0,
    affectedOrganizations: 0, managementIdentities: 0, review: "v1", keys: [],
  }
  assert.equal(keyActions(item).stage, false)
  const key = { id: "new", fingerprint: "digest", createdAt: "" }
  item.keys.push({ ...key, status: "active" }, { ...key, id: "old", status: "overlap" })
  assert.deepEqual(keyActions(item), { add: false, stage: true, cancel: "new" })
  item.keys[1].status = "retired"
  assert.deepEqual(keyActions(item), { add: true, stage: true, cancel: undefined })
  item.available = false
  assert.equal(keyActions(item).add, false)
})

test("public key review agrees with the canonical fingerprint and refuses private material", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString()
  const der = publicKey.export({ type: "spki", format: "der" })
  const secret = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  assert.equal(await fingerprint(pem), createHash("sha256").update(der).digest("base64url"))
  assert.equal(await fingerprint(secret), undefined)
  assert.equal(await fingerprint(pem + secret), undefined)
  assert.equal(await fingerprint(""), undefined)
})

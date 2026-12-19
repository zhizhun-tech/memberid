import assert from "node:assert/strict"
import { test } from "node:test"
import {
  publicCertificates,
  validTemplate,
  eligibleRules,
  enrollmentChange,
} from "../src/applications/saml-values.ts"

test("SP trust accepts complete public blocks only", () => {
  const block = "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----"
  assert.deepEqual(publicCertificates(block + "\n" + block), [block, block])
  assert.equal(publicCertificates(block + "extra"), undefined)
  assert.equal(publicCertificates(block.repeat(5)), undefined)
  assert.equal(publicCertificates(block.slice(1)), undefined)
  assert.deepEqual(publicCertificates(""), [])
})
test("removing a tenant from sharing excludes its username rule", () => {
  const current = {
    enrollmentMode: "open" as const,
    usernameOrganizations: ["owner", "customer", "another"].map((organizationId) => ({
      organizationId,
      displayName: "Org",
    })),
  }
  assert.deepEqual(
    eligibleRules(current, "owner", "selected", ["customer"]).map((x) => x.organizationId),
    ["owner", "customer"]
  )
  assert.ok(enrollmentChange(current, "ownerOnly", []))
  assert.equal(validTemplate("organization-{username}"), true)
  assert.equal(validTemplate("a".repeat(64) + "{username}"), false)
  assert.equal(validTemplate("{username}{username}"), false)
})

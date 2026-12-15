import assert from "node:assert/strict"
import { test } from "node:test"
import {
  approvalIds,
  enrollmentWarning,
  registrationInput,
  signingCertificates,
  usernameMapping,
} from "../src/saml-service-providers.ts"
import type { SAMLServiceProvider } from "../src/saml-service-providers.ts"
import { routeURL, parseRoute } from "../src/routes.ts"
import { describeEvent } from "../src/operation-history.ts"

test("certificate input preserves complete blocks and rejects extra material", () => {
  const certificate =
    "-----BEGIN CERTIFICATE-----\nsynthetic-public-certificate\n-----END CERTIFICATE-----"
  assert.deepEqual(
    signingCertificates(`  ${certificate}\n\n${certificate}\n`),
    [certificate, certificate]
  )
  assert.deepEqual(signingCertificates(""), [])
  for (const invalid of [
    certificate + "PRIVATE KEY",
    certificate.replace("END CERTIFICATE", "END KEY"),
    Array(5).fill(certificate).join("\n"),
  ])
    assert.throws(() => signingCertificates(invalid))
})

test("registration edits preserve an explicit legacy NameID format", () => {
  const item: SAMLServiceProvider = {
    id: "legacy-sp",
    displayName: "Legacy app",
    organizationId: "org_example",
    entityId: "https://sp.example.test/metadata",
    acsUrl: "https://sp.example.test/acs",
    nameIdFormat: "unspecified",
    enabled: false,
    allowUnsignedRequests: true,
    allowMissingUsername: true,
    signingCertificates: null,
    preauthorized: false,
    attributes: null,
    revision: 2,
    retired: false,
    enrollmentMode: "selected",
    approvedOrganizationIds: ["org_b", "org_c"],
    usernameTemplates: { org_b: "partner-{username}" },
    usernameOrganizations: [{ organizationId: "org_b", displayName: "Partner" }],
  }
  assert.deepEqual(
    registrationInput(item).usernameTemplates,
    item.usernameTemplates
  )
  assert.ok(!("usernameOrganizations" in registrationInput(item)))
  assert.equal(registrationInput(item).allowMissingUsername, true)
  assert.equal(registrationInput(item).nameIdFormat, "unspecified")
  assert.equal(registrationInput(item).enrollmentMode, "selected")
  assert.deepEqual(registrationInput(item).approvedOrganizationIds, [
    "org_b",
    "org_c",
  ])
  const ids = approvalIds(" org_c\r\n\norg_b  ")
  assert.equal(enrollmentWarning(item, "selected", ids), "")
  assert.match(enrollmentWarning(item, "selected", ["org_c"]), /重新加入/)
  assert.match(enrollmentWarning(item, "open", []), /清空名单/)
  assert.match(enrollmentWarning(item, "ownerOnly", []), /所有外部组织/)
})

test("username mapping status follows visible rows, edits and clearing", () => {
  const orgs = [
    { organizationId: "org_a", displayName: "Team" },
    { organizationId: "org_b", displayName: "Team" },
  ]
  const saved = { org_b: "partner-{username}" }
  const current = usernameMapping(orgs, saved)
  assert.equal(current.status, "已启用 1/2")
  assert.equal(current.changed, false)
  assert.deepEqual(
    current.rows.map((row) => row.status),
    ["未配置，无法登录", "必须发送"]
  )
  assert.deepEqual(
    usernameMapping(orgs, saved, saved, false).rows.map((row) => row.status),
    ["不发送", "有用户名时发送"]
  )
  for (const value of [
    "{email}",
    "{username}{username}",
    "-invalid{username}",
    "a".repeat(64) + "{username}",
  ]) {
    const invalid = usernameMapping(orgs, saved, { org_b: value })
    assert.equal(invalid.invalid, true)
    assert.equal(invalid.status, "模板无效")
  }
  assert.equal(usernameMapping(orgs).status, "未配置")
  for (const off of [
    usernameMapping(orgs, saved, { org_b: "" }, false),
    usernameMapping(orgs.slice(0, 1), saved, saved, false),
  ]) {
    assert.equal(off.status, "已关闭")
    assert.equal(off.changed, true)
    assert.deepEqual(off.templates, {})
  }
  assert.equal(
    usernameMapping(orgs, {}, { org_a: "a".repeat(63) + "{username}" }).invalid,
    false
  )
})

test("SAML directory links retain scope, cursor and selected registration", () => {
  const url = routeURL({
    view: "saml-service-providers",
    org: "org_example",
    after: "first-sp",
    serviceProvider: "selected-sp",
  })
  const route = parseRoute(url)
  assert.equal(route?.view, "saml-service-providers")
  assert.equal(route?.org, "org_example")
  assert.equal(route?.query.get("after"), "first-sp")
  assert.equal(route?.query.get("serviceProviderId"), "selected-sp")
  const join = routeURL({ view: "saml-service-providers", join: "app_example" })
  assert.equal(join, "/saml-service-providers?join=app_example")
  assert.equal(parseRoute(join)?.query.get("join"), "app_example")
  assert.equal(
    routeURL({
      view: "saml-service-providers",
      org: "org_example",
      used: true,
    }),
    "/organizations/org_example/saml-service-providers?tab=used"
  )
  assert.equal(parseRoute("/saml-service-providers")?.org, "")
  assert.equal(
    parseRoute("/organizations/org_example/saml-service-providers/arbitrary"),
    null
  )
})

test("SAML history describes retirement and routes to the registered application", () => {
  const result = describeEvent({
    id: 1,
    actor: "installation-manager",
    organizationId: "org_example",
    memberId: "",
    action: "saml.serviceProvider.configure",
    links: { organizationId: "org_example", applicationId: "example" },
    changes: { id: "old-example", retired: true, enabled: false, revision: 3 },
    previous: { enabled: true, revision: 2 },
    snapshot: { targetName: "Example application" },
    createdAt: "2026-11-15T00:00:00Z",
  })
  assert.equal(result.action, "退役 SAML 应用")
  assert.equal(result.targetName, "Example application")
  assert.equal(
    result.targetURL,
    "/organizations/org_example/saml-service-providers?serviceProviderId=example"
  )
})

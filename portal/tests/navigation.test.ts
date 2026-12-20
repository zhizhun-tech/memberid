import assert from "node:assert/strict"
import test from "node:test"
import { linkTo, pages, platformPages, resolvePage, type Page } from "../src/navigation.ts"

const system = "10000000-0000-4000-8000-000000000001"
const org = "20000000-0000-4000-8000-000000000002"
const app = "30000000-0000-4000-8000-000000000003"
const memberId = "40000000-0000-4000-8000-000000000004"
const platform = { memberId, organizationId: system, displayName: "Admin", platform: true }
const local = { ...platform, organizationId: org, platform: false }
const url = (path: string) => new URL(path, "https://portal.example.test")

test("the administrator role determines the landing area and default search scope", () => {
  assert.equal(resolvePage(platform, url("/"))?.page, "organizations")
  assert.equal(resolvePage(local, url("/"))?.page, "members")
  assert.equal(resolvePage(platform, url("/members"))?.page, "allMembers")
  assert.equal(resolvePage(local, url("/members"))?.org, org)
  assert.equal(resolvePage(platform, url("/history"))?.page, "audit")
  assert.equal(resolvePage(platform, url(linkTo("history", org)))?.page, "history")
})

test("navigation preserves the selected organization and explicitly leaves it for platform pages", () => {
  for (const page of Object.keys(pages) as Page[]) {
    const path = url(linkTo(page, org))
    const result = resolvePage(platform, path)
    assert.equal(result?.page, page)
    assert.equal(result.org, platformPages.includes(page) ? undefined : org)
    if (!platformPages.includes(page)) assert.equal(resolvePage(local, path)?.page, page)
  }
  assert.equal(resolvePage(platform, url(linkTo("members", system)))?.org, system)
  assert.equal(resolvePage(platform, url(linkTo("directory", system))), undefined)
})

test("unknown and ambiguous targets do not fall back to a different organization", () => {
  assert.equal(resolvePage(local, url(linkTo("members", system))), undefined)
  assert.equal(resolvePage(platform, url("/members?org=invalid")), undefined)
  assert.equal(resolvePage(platform, url("/members?org=" + org + "&org=" + system)), undefined)
  assert.equal(resolvePage(local, url("/applications?view=logout")), undefined)
  assert.equal(resolvePage(platform, url("/unknown")), undefined)
})

test("shared enrollment links keep the protocol and require a recipient before platform review", () => {
  for (const protocol of ["oidc", "saml"]) {
    const path = "/applications?" + protocol + "=" + app
    const choose = resolvePage(platform, url(path))
    assert.equal(choose?.page, "organizations")
    assert.deepEqual(choose.invite, { protocol, id: app })
    assert.equal(resolvePage(local, url(path))?.page, "uses")
    const selected = resolvePage(platform, url(path + "&org=" + org))
    assert.equal(selected?.page, "uses")
    assert.equal(selected.org, org)
    assert.deepEqual(selected.invite, choose.invite)
  }
})

test("older organization tool links ask platform administrators to select the organization", () => {
  for (const tool of ["providers", "groups"] as const) {
    const path = url(linkTo(tool))
    assert.equal(resolvePage(platform, path)?.destination, tool)
    assert.equal(resolvePage(local, path)?.page, tool)
    assert.equal(resolvePage(platform, url(linkTo(tool, org)))?.page, tool)
  }
})

import assert from "node:assert/strict"
import { test } from "node:test"
import { editScopes, updateLists, changes, selectionChanges, consentRequirement, approvalStatus } from "../src/applications/decisions.ts"
import type { Models } from "../src/applications/transport.ts"

test("configuration checks distinguish required approval, personal consent and existing decisions", () => {
  const scope = { id: "c2d81705-68ed-443d-99d8-fd786e99a9c8", name: "read", description: "Read", consentBy: "member" as const }
  const item = { approved: [], preauthorized: false }
  assert.equal(approvalStatus(scope, item, "administrators"), "待管理员批准")
  assert.equal(approvalStatus(scope, item, "members"), "可由成员同意")
  assert.equal(approvalStatus({ ...scope, consentBy: "administrator" }, item, "members"), "待管理员批准")
  assert.equal(approvalStatus(scope, { ...item, withdrawnScopes: ["read"] }, "members"), "本组织已撤销")
  assert.equal(approvalStatus(scope, { ...item, approved: ["read"] }, "administrators"), "已批准，缺少同意时需管理员补充")
  assert.equal(approvalStatus(scope, { preauthorized: true, approved: ["read"] }, "members"), "组织已同意")
})

test("organization policy cannot relax administrator consent or an explicit withdrawal", () => {
  const read = { id: "c2d81705-68ed-443d-99d8-fd786e99a9c8", name: "read", description: "Read", consentBy: "member" as const }
  assert.equal(consentRequirement(read, { consentPolicy: "administrators" }), "仅管理员可同意")
  assert.equal(consentRequirement(read, { consentPolicy: "members" }), "成员或管理员可同意")
  assert.equal(consentRequirement({ ...read, consentBy: "administrator" }, { consentPolicy: "members" }), "仅管理员可同意")
  assert.equal(consentRequirement(read, { consentPolicy: "members", withdrawnScopes: ["read"] }), "本组织已撤销")
})

const rules: Models["APIDecision"][] = [
  { authority: "resource", scopes: ["read", "write"] },
  { authority: "client", scopes: ["read", "write"] },
  {
    authority: "consumer",
    scopes: ["read", "write"],
    preauthorized: true,
    offlineConsent: true,
    selections: [
      { scope: "read", mode: "all" },
      { scope: "write", mode: "selected", memberIds: ["member"], groupIds: [] },
    ],
  },
]
test("removing declarations preserves independent approvals, lists and offline consent", () => {
  const removed = editScopes(rules, rules, 1, [])
  assert.deepEqual(removed[1].scopes, [])
  assert.deepEqual(removed[2], rules[2])
  const withdrawn = editScopes(rules, removed, 2, ["read"])
  const declared = editScopes(rules, withdrawn, 1, ["write"])
  assert.deepEqual(declared[2], withdrawn[2])
  assert.deepEqual(declared[2].scopes, ["read"])
})

test("restoring an offer cannot restore a withdrawn scope or broaden waived access", () => {
  const narrowed = editScopes(rules, rules, 0, ["read"])
  const offered = editScopes(rules, narrowed, 0, ["read", "write"])
  assert.deepEqual(offered[1].scopes, ["read"])
  assert.deepEqual(offered[2].scopes, ["read"])
  assert.equal(offered[2].preauthorized, true)
  assert.equal(offered[2].offlineConsent, true)
  const declared = editScopes(rules, offered, 1, ["read", "write"])
  const expanded = editScopes(rules, declared, 2, ["read", "write"])
  assert.equal(expanded[2].preauthorized, false)
  assert.equal(expanded[2].offlineConsent, undefined)
  assert.deepEqual(expanded[2].selections, rules[2].selections)
  assert.equal(changes(rules, expanded)[2].selections, undefined)
})
test("one review can accept two defaults and restrict the third permission", () => {
  const initial: Models["APIDecision"][] = [{ authority: "consumer", scopes: [] }]
  const scopes = ["approve", "create", "read"]
  const selected = editScopes(initial, initial, 0, scopes)
  assert.deepEqual(selected[0].selections, scopes.map((scope) => ({ scope, mode: "all" })))
  const list = { mode: "selected" as const, groupIds: ["finance"], memberIds: ["substitute"] }
  const edited = updateLists(selected[0], ["approve"], () => list)
  const expected = [
    { scope: "approve", ...list },
    { scope: "create", mode: "all" },
    { scope: "read", mode: "all" },
  ]
  assert.deepEqual(selectionChanges([], edited.selections).map((d) => d.proposed), expected)
  const [submitted] = changes(initial, [edited])
  assert.deepEqual(submitted.selections, expected)
  assert.equal(submitted.preauthorized, false)
  assert.equal(submitted.offlineConsent, undefined)
})
test("adding a permission preserves closed and missing lists across repeated edits", () => {
  const closed = { scope: "closed", mode: "selected" as const, groupIds: [], memberIds: [] }
  const initial: Models["APIDecision"][] = [
    { authority: "consumer", scopes: ["closed", "missing"], selections: [closed] },
  ]
  const draft = editScopes(initial, initial, 0, ["new"])
  const again = editScopes(initial, draft, 0, ["new", "closed", "missing"])
  const added = { scope: "new", mode: "all" }
  assert.deepEqual(again[0].selections, [added, closed])
  assert.deepEqual(changes(initial, again)[0].selections, [added])
  const broadened = updateLists(again[0], ["closed"], () => ({ mode: "all" }))
  assert.deepEqual(changes(initial, [broadened])[0].selections, [added, { scope: "closed", mode: "all" }])
})
test("bulk list changes preserve other scopes and submit only changed selections", () => {
  const edited = updateLists(rules[2], ["read"], () => ({ mode: "selected", memberIds: [], groupIds: [] }))
  const body = changes(rules, [rules[0], rules[1], edited])
  assert.deepEqual(body[2].scopes, ["read", "write"])
  assert.deepEqual(body[2].selections, [{ scope: "read", mode: "selected", memberIds: [], groupIds: [] }])
  assert.deepEqual(edited.selections?.[1], rules[2].selections?.[1])
})

test("inheriting a request policy requires no owner decision and does not imply consent", () => {
  const initial: Models["APIDecision"][] = [
    { authority: "resource", useDefaults: true, scopes: ["read"] },
    { authority: "client", scopes: [] },
    { authority: "consumer", scopes: [] },
  ]
  const declared = editScopes(initial, initial, 1, ["read"])
  const submitted = changes(initial, declared)
  assert.deepEqual(submitted.map((d) => d.authority), ["client", "consumer"])
  assert.deepEqual(submitted[1].scopes, [])
  const restricted = [{ ...initial[0], useDefaults: false, scopes: [] }, ...initial.slice(1)]
  assert.deepEqual(changes(initial, restricted)[0].scopes, [])
  assert.equal(changes(restricted, initial)[0].useDefaults, true)
})
test("selection review distinguishes withdrawal, empty selection and an unchanged full list", () => {
  const before = rules[2].selections
  const after: Models["APIScopeSelection"][] = [
    { scope: "read", mode: "all", memberIds: [], groupIds: [] },
    { scope: "new", mode: "selected", memberIds: [], groupIds: [] },
  ]
  assert.deepEqual(selectionChanges(before, after), [
    { scope: "write", previous: before?.[1], proposed: undefined },
    { scope: "new", previous: undefined, proposed: after[1] },
  ])
})

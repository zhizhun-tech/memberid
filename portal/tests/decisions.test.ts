import assert from "node:assert/strict"
import { test } from "node:test"
import { editScopes, updateLists, changes, selectionChanges } from "../src/applications/decisions.ts"
import type { Models } from "../src/applications/transport.ts"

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
test("restoring an offer cannot restore a withdrawn scope or broaden waived access", () => {
  const narrowed = editScopes(rules, 0, ["read"])
  const offered = editScopes(narrowed, 0, ["read", "write"])
  assert.deepEqual(offered[1].scopes, ["read"])
  assert.deepEqual(offered[2].scopes, ["read"])
  assert.equal(offered[2].preauthorized, true)
  assert.equal(offered[2].offlineConsent, true)
  const expanded = editScopes(editScopes(offered, 1, ["read", "write"]), 2, ["read", "write"])
  assert.equal(expanded[2].preauthorized, false)
  assert.equal(expanded[2].offlineConsent, undefined)
  assert.deepEqual(expanded[2].selections, [{ scope: "read", mode: "all" }])
})
test("bulk list changes preserve other scopes and submit only changed selections", () => {
  const edited = updateLists(rules[2], ["read"], () => ({ mode: "selected", memberIds: [], groupIds: [] }))
  const body = changes(rules, [rules[0], rules[1], edited])
  assert.deepEqual(body[2].scopes, ["read", "write"])
  assert.deepEqual(body[2].selections, [{ scope: "read", mode: "selected", memberIds: [], groupIds: [] }])
  assert.deepEqual(edited.selections?.[1], rules[2].selections?.[1])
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

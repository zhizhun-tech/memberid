import assert from "node:assert/strict"
import test from "node:test"
import {
  changeDecision,
  decisionChanges,
  selectionChanges,
  updateSelections,
  type Decision,
} from "../src/api-decisions.ts"

test("bulk selection edits preserve other scopes and show the same changes as save", () => {
  const all = { mode: "all" as const, memberIds: [], groupIds: [] }
  const scopes = ["approve", "read", "write"]
  const initial: Decision = {
    authority: "consumer",
    scopes,
    preauthorized: true,
    selections: scopes.map((scope) => ({ scope, ...all })),
  }
  const draft = updateSelections(initial, ["read", "write"], () => ({
    mode: "selected",
    memberIds: ["member"],
    groupIds: ["group"],
  }))
  const next = updateSelections(draft, ["write"], () => ({
    mode: "selected",
    memberIds: [],
    groupIds: [],
  }))
  const differences = selectionChanges(initial.selections, next.selections)
  assert.deepEqual(
    differences.map((c) => c.scope),
    ["read", "write"]
  )
  assert.deepEqual(
    decisionChanges([initial], [next])[0].selections,
    differences.map((c) => c.after)
  )
  assert.deepEqual(next.selections?.[0], initial.selections?.[0])
  assert.deepEqual(next.selections?.[2], {
    scope: "write",
    mode: "selected",
    memberIds: [],
    groupIds: [],
  })
  const narrowed = changeDecision([next], 0, ["read"])
  const readded = changeDecision(narrowed, 0, scopes)
  assert.deepEqual(readded[0].selections, [next.selections?.[1]])
  assert.equal(readded[0].preauthorized, false)
})

test("approvals retain only uninterrupted choices and never extend the waiver implicitly", () => {
  const read = ["read"],
    both = ["publish", "read"]
  const initial: Decision[] = [
    { authority: "resource", scopes: read, preauthorized: false },
    { authority: "client", scopes: read, preauthorized: false },
    { authority: "consumer", scopes: read, preauthorized: true },
  ]
  let draft = changeDecision(initial, 0, both)
  assert.deepEqual(draft.slice(1), initial.slice(1))
  draft = changeDecision(draft, 1, both)
  assert.deepEqual(draft[2], initial[2])
  draft = changeDecision(draft, 2, both)
  assert.equal(draft[2].preauthorized, false)
  draft = changeDecision(draft, 2, both, true)
  assert.deepEqual(changeDecision(draft, 0, read), initial)
  assert.deepEqual(changeDecision(draft, 1, [])[2], {
    authority: "consumer",
    scopes: [],
    preauthorized: false,
  })
})

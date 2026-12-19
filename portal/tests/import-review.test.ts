import assert from "node:assert/strict"
import test from "node:test"
import {
  inspect,
  ready,
  submitRows,
  type Candidate,
  type Failure,
  type ImportAPI,
  type Row,
} from "../src/import-review.ts"

const people: Candidate[] = ["first", "second", "third"].map((employeeId) => ({
  displayName: "Example",
  employeeId,
  selection: "pick-" + employeeId,
}))
const failure = (status: number, code: string): Failure => ({
  status,
  code,
  title: "Error",
  requestId: "test",
})
const signal = new AbortController().signal
const api: ImportAPI = {
  evidence: async (row) => ({ data: { evidence: row.selection } }),
  review: async (evidence) => ({
    data: { items: evidence.map((confirmation, index) => ({ index, confirmation })) },
  }),
  confirm: async (row, confirmation) => {
    assert.equal(confirmation, row.selection)
    return { data: { memberId: row.employeeId, created: true } }
  },
}
const ignore = () => {}

test("row indices refer to successful verifications, even when another lookup fails", async () => {
  const rows = await inspect(
    {
      ...api,
      evidence: (row) =>
        row === people[1]
          ? Promise.resolve({ error: failure(409, "directory_ineligible") })
          : api.evidence(row),
      review: async (evidence) => {
        assert.deepEqual(evidence, ["pick-first", "pick-third"])
        return {
          data: {
            items: [
              { index: 1, confirmation: evidence[1] },
              { index: 0, rejectCreation: true, usernameIssue: "taken" },
            ],
          },
        }
      },
    },
    people,
    signal,
    ignore
  )
  assert.deepEqual(rows.map(ready), [false, false, true])
  assert.equal(rows[2].preview?.confirmation, "pick-third")
  assert.match(rows[1].issue!, /员工/)
})

test("missing and duplicate decisions, or a missing confirmation, cannot authorize a row", async () => {
  const rows = await inspect(
    {
      ...api,
      review: async () => ({
        data: {
          items: [{ index: 1, confirmation: "a" }, { index: 1, confirmation: "b" }, { index: 2 }],
        },
      }),
    },
    people,
    signal,
    ignore
  )
  assert.ok(rows.every((row) => !ready(row) && row.issue))
})

test("stale single-employee review and lost replies require a new explicit review", async () => {
  for (const stale of [true, false]) {
    let writes = 0
    const client: ImportAPI = {
      ...api,
      confirm: async () => {
        writes++
        if (stale) return { error: failure(409, "review_changed") }
        throw new Error("offline")
      },
    }
    let rows = await inspect(client, stale ? people.slice(0, 1) : people, signal, ignore)
    assert.equal(rows[0].preview?.confirmation, "pick-first")
    const show = (next: Row[]) => {
      rows = next
    }
    await submitRows(client, rows, signal, show)
    assert.match(rows[0].issue!, stale ? /重新预览/ : /未知/)
    assert.ok(!rows.some(ready))
    await submitRows(client, rows, signal, show)
    assert.equal(writes, 1)
  }
})

test("an authorization failure or workspace change stops the remaining writes", async () => {
  for (const cancelled of [false, true]) {
    const controller = new AbortController()
    let rows = await inspect(api, people, controller.signal, ignore)
    const calls: string[] = []
    await submitRows(
      {
        ...api,
        confirm: async (row, confirmation) => {
          calls.push(row.employeeId)
          if (row === people[0]) return api.confirm(row, confirmation)
          if (cancelled) controller.abort()
          return { error: failure(403, "forbidden") }
        },
      },
      rows,
      controller.signal,
      (next) => {
        rows = next
      }
    )
    assert.deepEqual(calls, ["first", "second"])
    assert.equal(rows[0].result?.memberId, "first")
    assert.ok(!rows.some(ready))
  }
})

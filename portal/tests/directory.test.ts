import assert from "node:assert/strict"
import { test } from "node:test"
import {
  type Grant,
  canReplace,
  migration,
  replacement,
} from "../src/applications/directory-values.ts"

const off = { memberAccess: "none", groupDirectoryRead: false } as const
const view: Grant = {
  organizationId: "consumer",
  organizationName: "Customer",
  clientId: "client",
  displayName: "Reader",
  ownerOrganizationId: "owner",
  ownerName: "Publisher",
  revision: 0,
  activationId: "first",
  status: "inactive",
  reason: "notGranted",
  relationship: "consumer",
  published: true,
  clientEnabled: true,
  organizationEnabled: true,
  credentialReady: true,
  signInPolicy: "block",
  policyAllowsSignIn: false,
  selectedGroupCount: 0,
  groupSelectionRevision: 7,
  configured: off,
  effective: off,
}

test("first consumer approval binds the reviewed enrollment and empty group selection", () => {
  const grant = { memberAccess: "lookup", groupDirectoryRead: true } as const
  assert.ok(canReplace(view, grant))
  assert.deepEqual(replacement(view, { ...grant, enrollmentRead: true }), {
    ...grant,
    expectedRevision: 0,
    expectedActivationId: "first",
    expectedGroupSelectionRevision: 7,
  })
  const owner = { ...view, relationship: "owner" as const }
  assert.deepEqual(replacement(owner, off), { ...off, expectedRevision: 0, enrollmentRead: false })
})

test("a refreshed view keeps independent changes and cannot replay a blocked addition", () => {
  const draft = { memberAccess: "read" as const }
  const current: Grant = {
    ...view,
    reason: "clientDisabled",
    revision: 2,
    configured: { memberAccess: "lookup", groupDirectoryRead: true },
  }
  assert.equal(canReplace(current, { ...current.configured, ...draft }), false)
  assert.ok(canReplace(current, off))
  assert.deepEqual(replacement(current, { ...current.configured, memberAccess: "none" }), {
    expectedRevision: 2,
    memberAccess: "none",
    groupDirectoryRead: true,
  })
})

test("migration never selects a default or inherits an earlier enrollment decision", () => {
  const inactive = { status: "inactive" as const }
  const historical: Grant = {
    ...view,
    revision: 5,
    pending: {
      sourceVersion: 58,
      memberRead: { status: "pendingReview" },
      groupDirectoryRead: inactive,
      enrollmentRead: inactive,
      decisions: ["revoke", "enroll"],
    },
  }
  assert.equal(migration(historical), undefined)
  assert.equal(migration(historical, "enroll"), undefined)
  assert.deepEqual(migration(historical, "enroll", "lookup"), {
    expectedRevision: 5, decision: "enroll", memberAccess: "lookup", signInPolicy: "block",
  })
  historical.pending!.decisions = ["revoke", "grant"]
  assert.equal(migration(historical, "enroll", "read"), undefined)
  assert.deepEqual(migration(historical, "grant", "read"), {
    expectedRevision: 5, decision: "grant", memberAccess: "read",
  })
  assert.deepEqual(migration(historical, "revoke", "read"), {
    expectedRevision: 5, decision: "revoke",
  })
})

import type { Models } from "./transport.ts"

export type Grant = Models["DirectoryGrant"]
export type Rights = Models["DirectoryRights"]
export type Decision = Models["DirectoryMigrationDecision"]
export type Access = Models["DirectoryMemberAccess"]

export function replacement(view: Grant, proposed: Rights): Models["DirectoryGrantChange"] {
  return {
    expectedRevision: view.revision,
    memberAccess: proposed.memberAccess,
    groupDirectoryRead: proposed.groupDirectoryRead,
    ...(view.relationship === "owner" && { enrollmentRead: !!proposed.enrollmentRead }),
    ...(view.relationship === "consumer" && !view.revision && { expectedActivationId: view.activationId }),
    ...(proposed.groupDirectoryRead && !view.configured.groupDirectoryRead && {
      expectedGroupSelectionRevision: view.groupSelectionRevision,
    }),
  }
}

export function migration(
  view: Grant,
  decision?: Decision["decision"],
  memberAccess?: Exclude<Access, "none">
): Decision | undefined {
  if (!decision || !view.pending?.decisions.includes(decision)) return
  const expectedRevision = view.revision
  if (decision === "revoke") return { expectedRevision, decision }
  if (!memberAccess) return
  return decision === "enroll"
    ? { expectedRevision, decision, memberAccess, signInPolicy: "block" }
    : { expectedRevision, decision, memberAccess }
}

export function unavailable(view: Grant) {
  return !!view.reason && view.reason !== "notGranted"
}

export function canSetLevel(view: Grant, level: Access) {
  const old = view.configured.memberAccess
  return !unavailable(view) || level === "none" || old === "read" || level === old
}

// Keep a conflicting draft visible without re-granting a blocked capability.
export function canReplace(view: Grant, proposed: Rights) {
  const old = view.configured
  const changed =
    old.memberAccess !== proposed.memberAccess ||
    old.groupDirectoryRead !== proposed.groupDirectoryRead ||
    old.enrollmentRead !== proposed.enrollmentRead
  if (!changed || view.pending || view.relationship === "none") return false
  if (!unavailable(view)) return true
  return (
    canSetLevel(view, proposed.memberAccess) &&
    (!proposed.groupDirectoryRead || old.groupDirectoryRead) &&
    (!proposed.enrollmentRead || !!old.enrollmentRead)
  )
}

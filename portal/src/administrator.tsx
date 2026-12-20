import { useCallback } from "react"
import { browserAPI, type AdministratorTarget, type MemberPath } from "./bff.ts"
import type { Workspace } from "./session.ts"
import { SensitiveReview } from "./review.tsx"

const api = browserAPI()

export function AssignmentReview({
  workspace,
  target,
  close,
}: {
  workspace: Workspace
  target: AdministratorTarget
  close: (result: "cancel" | "success" | "reload") => void
}) {
  const {
    session: { csrf },
  } = workspace
  const { organizationId, memberId, displayName, enabled } = target
  const role =
    workspace.session.actor.platform && organizationId === workspace.session.actor.organizationId
      ? "平台管理员权限"
      : "组织管理员权限"
  const path: MemberPath = { organizationId, memberId }
  const check = useCallback(
    async (signal: AbortSignal) => {
      const { data } = await api.administrator(csrf, signal, { organizationId, memberId })
      return (
        data?.enabled === enabled &&
        data.memberId === memberId &&
        data.organizationId === organizationId &&
        data.displayName === displayName
      )
    },
    [csrf, organizationId, memberId, displayName, enabled]
  )
  return (
    <SensitiveReview
      workspace={workspace}
      close={close}
      title={(enabled ? "撤销" : "授予") + role}
      check={check}
      submit={(signal, confirmation) => api.assign(csrf, signal, path, !enabled, confirmation)}
    >
      <strong>{displayName}</strong>
      <p>
        成员 ID <code>{memberId}</code>
      </p>
      <p>
        组织 ID <code>{organizationId}</code>
      </p>
    </SensitiveReview>
  )
}

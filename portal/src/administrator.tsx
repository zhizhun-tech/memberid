import { Button, Input } from "antd"
import { useCallback, useEffect, useState } from "react"
import { browserAPI, type AdministratorTarget, type MemberPath } from "./bff.ts"
import type { Workspace } from "./session.ts"
import { SensitiveReview } from "./review.tsx"

const api = browserAPI()
const id = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/

export function Administrator({ workspace }: { workspace: Workspace }) {
  const {
    session: { csrf, actor },
    signal,
  } = workspace
  const [organizationId, setOrganization] = useState(actor.organizationId)
  const [memberId, setMember] = useState("")
  const [loading, setLoading] = useState(false)
  const [feedback, setFeedback] = useState("")
  const [target, setTarget] = useState<AdministratorTarget>()
  const [review, setReview] = useState(false)
  const [page] = useState(() => new AbortController())
  useEffect(() => () => page.abort(), [page])
  function reset() {
    setFeedback("")
    setTarget(undefined)
  }
  async function lookup() {
    if (loading) return
    reset()
    if (!id.test(organizationId) || !id.test(memberId)) {
      setFeedback("请输入有效的组织和成员 ID")
      return
    }
    setLoading(true)
    try {
      const { data, error } = await api.administrator(
        csrf,
        AbortSignal.any([signal, page.signal, AbortSignal.timeout(20000)]),
        { organizationId, memberId }
      )
      if (data) setTarget(data)
      else
        setFeedback(
          error.status === 403
            ? "当前身份无权查看该成员"
            : error.status === 404
              ? "未找到成员"
              : "查询失败，请重试"
        )
    } catch {
      setFeedback("无法连接管理门户，请重试")
    } finally {
      setLoading(false)
    }
  }
  return (
    <>
      <form
        className="role-search"
        onSubmit={(event) => {
          event.preventDefault()
          void lookup()
        }}
      >
        {actor.platform && (
          <label>
            组织 ID
            <Input
              readOnly={loading}
              value={organizationId}
              onChange={(event) => {
                reset()
                setOrganization(event.target.value.trim())
              }}
            />
          </label>
        )}
        <label>
          成员 ID
          <Input
            readOnly={loading}
            value={memberId}
            onChange={(event) => {
              reset()
              setMember(event.target.value.trim())
            }}
          />
        </label>
        <Button htmlType="submit" loading={loading}>
          查询
        </Button>
      </form>
      <div role="status" className="feedback">
        {feedback}
      </div>
      {target && (
        <>
          <dl>
            <dt>成员</dt>
            <dd>{target.displayName}</dd>
            <dt>组织 ID</dt>
            <dd>
              <code>{target.organizationId}</code>
            </dd>
            <dt>管理员权限</dt>
            <dd>{target.enabled ? "已授予" : "未授予"}</dd>
          </dl>
          {target.memberId !== actor.memberId && (
            <div className="role-change">
              <Button type="primary" danger={target.enabled} onClick={() => setReview(true)}>
                {target.enabled ? "撤销管理员权限" : "授予管理员权限"}
              </Button>
            </div>
          )}
          {review && (
            <AssignmentReview
              workspace={workspace}
              target={target}
              close={(result) => {
                setReview(false)
                if (result === "success") {
                  setTarget({ ...target, enabled: !target.enabled })
                  setFeedback(target.enabled ? "已撤销管理员权限" : "已授予管理员权限")
                }
                if (result === "reload") reset()
              }}
            />
          )}
        </>
      )}
    </>
  )
}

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
      title={enabled ? "撤销管理员权限" : "授予管理员权限"}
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

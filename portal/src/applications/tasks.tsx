import { Alert, Button, Modal, Spin } from "antd"
import { useEffect, useState, type ReactNode } from "react"
import type { Workspace } from "../session.ts"
import { SensitiveReview } from "../review.tsx"
import type { Change, Query } from "./transport.ts"

export type Scope = { workspace: Workspace; organizationId: string }

// Changing a target drops the previous result immediately. Routine session
// checks keep the same scope and leave the editor and its focus intact.
export function useQuery<T>(workspace: Workspace, key: string, load: Query<T>) {
  const {
    signal,
    session: { csrf },
  } = workspace
  const [stamp, setStamp] = useState(0)
  const [result, setResult] = useState<{ key: string; stamp: number; data?: T; message?: string }>()
  const reload = () => setStamp((n) => n + 1)
  useEffect(() => {
    const page = new AbortController()
    const active = AbortSignal.any([signal, page.signal])
    void load(csrf, AbortSignal.any([active, AbortSignal.timeout(25000)]))
      .then((data) => {
        if (!active.aborted) setResult({ key, stamp, data })
      })
      .catch((error) => {
        if (!active.aborted)
          setResult({
            key,
            stamp,
            message:
              error instanceof Error && error.message.startsWith("当前身份")
                ? error.message
                : error instanceof Error && ["未找到记录", "请核对输入"].includes(error.message)
                  ? error.message
                  : "查询失败，请重试",
          })
      })
    return () => page.abort()
  }, [key, stamp, csrf, signal])
  const current = result?.key === key && result.stamp === stamp ? result : undefined
  return {
    data: current?.data,
    reload,
    status: !current ? (
      <Spin />
    ) : current.message ? (
      <Alert type="error" title={current.message} action={<Button onClick={reload}>重试</Button>} />
    ) : null,
  }
}

type Review = {
  title: string
  details: ReactNode
  check: (signal: AbortSignal) => Promise<boolean>
  submit: React.ComponentProps<typeof SensitiveReview>["submit"]
  done: () => void
}

export function useReview(workspace: Workspace) {
  const [pending, setPending] = useState<Review>()
  const [notice, setNotice] = useState("")
  const { csrf } = workspace.session
  function review<T, U>(
    title: string,
    details: ReactNode,
    change: Change<T>,
    reload: Query<U>,
    unchanged: (target: U) => boolean,
    saved: (result: T) => void
  ) {
    setNotice("")
    let outcome: T
    setPending({
      title,
      details,
      check: async (signal) => unchanged(await reload(csrf, signal)),
      submit: async (signal, confirmation) => {
        const { data, error } = await change(csrf, signal, confirmation)
        if (error) return error
        if (!data) throw new Error("Unconfirmed submission")
        outcome = data
      },
      done: () => saved(outcome),
    })
  }
  const dialog = pending && (
    <SensitiveReview
      workspace={workspace}
      title={pending.title}
      check={pending.check}
      submit={pending.submit}
      close={(result) => {
        setPending(undefined)
        if (result === "success") {
          setNotice("已保存")
          pending.done()
        }
        if (result === "reload") setNotice("请刷新并核对当前状态，再次提交前请重新检查变更。")
      }}
    >
      {pending.details}
    </SensitiveReview>
  )
  return {
    review,
    dialog,
    feedback: (
      <div className="app-result" role="status">
        {notice}
      </div>
    ),
  }
}

export function OneTimeSecret({
  label,
  id,
  secret,
  close,
}: {
  label: string
  id: string
  secret: string
  close: () => void
}) {
  return (
    <Modal
      open
      title="保存新凭据"
      onCancel={close}
      footer={
        <Button type="primary" onClick={close}>
          已保存并关闭
        </Button>
      }
    >
      <Alert showIcon type="warning" title="密钥仅显示一次，关闭前请安全保存" />
      <div className="app-secret">
        <strong>{label}</strong>
        <code>{id}</code>
        <code>{secret}</code>
      </div>
    </Modal>
  )
}

export const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean)
export const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/

export function Identifier({ name, id }: { name: string; id: string }) {
  return (
    <div className="app-id">
      <strong>{name}</strong>
      <code>{id}</code>
    </div>
  )
}

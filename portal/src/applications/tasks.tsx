import { Alert, Button, Modal } from "antd"
import type { ReactNode } from "react"
import type { Workspace } from "../session.ts"
import { useRead, useReview as useAction } from "../people.tsx"
import type { Change, Query } from "./transport.ts"

export type { Scope } from "../people.tsx"

export function useQuery<T>(workspace: Workspace, key: string, load: Query<T>) {
  return useRead(workspace, key, (signal) => load(workspace.session.csrf, signal))
}

export function useReview(workspace: Workspace) {
  const { review: submit, feedback } = useAction(workspace)
  const { csrf } = workspace.session
  function review<T, U>(
    title: string,
    details: ReactNode,
    change: Change<T>,
    reload: Query<U>,
    unchanged: (target: U) => boolean,
    saved: (result: T) => void
  ) {
    submit({
      title,
      details,
      check: async (signal) => {
        const { data } = await reload(csrf, signal)
        return data != null && unchanged(data)
      },
      send: (signal, confirmation) => change(csrf, signal, confirmation),
      done: saved,
    })
  }
  return { review, feedback }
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

export function enrollmentLink() {
  const params = new URLSearchParams(location.search)
  if (params.size !== 1) return
  for (const protocol of ["oidc", "saml"]) {
    const id = params.get(protocol)
    if (id && uuid.test(id)) return { protocol, id }
  }
}

export function EnrollmentAddress({ protocol, id }: { protocol: "oidc" | "saml"; id: string }) {
  return (
    <Identifier
      name="接入链接"
      id={location.origin + "/applications?" + new URLSearchParams({ [protocol]: id })}
    />
  )
}

export function Identifier({ name, id }: { name: string; id: string }) {
  return (
    <div className="app-id">
      <strong>{name}</strong>
      <code>{id}</code>
    </div>
  )
}

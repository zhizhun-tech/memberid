import { Alert, Button, Modal, Radio, Spin } from "antd"
import { useEffect, useState } from "react"
import { browserAPI, type Identity } from "./bff.ts"
import type { Workspace } from "./session.ts"

const api = browserAPI()
export const finishState = /^#finish=(action\.[A-Z2-7]{26,64})$/.exec(location.hash)?.[1]
if (finishState) history.replaceState(null, "", "/")

// Complete only from a new same-origin document. The session gate checks
// the Strict cookie before we present the single-use reference.
export function Completion({ workspace }: { workspace: Workspace }) {
  const {
    session: { csrf },
    signal,
  } = workspace
  const [failed, setFailed] = useState(false)
  const [verified, setVerified] = useState(false)
  useEffect(() => {
    async function finish() {
      try {
        const { data } = await api.complete(
          csrf,
          AbortSignal.any([signal, AbortSignal.timeout(30000)]),
          finishState!
        )
        if (signal.aborted) return
        if (data?.verified) {
          const channel = new BroadcastChannel("memberid-review-" + finishState)
          channel.postMessage("verified")
          channel.close()
          setVerified(true)
          window.close()
          return
        }
        if (data?.destination) {
          const channel = new BroadcastChannel("memberid-admin-portal")
          channel.postMessage("verify")
          channel.close()
          location.replace(data.destination)
          return
        }
      } catch {}
      if (!signal.aborted) setFailed(true)
    }
    void finish()
  }, [csrf, signal])
  return (
    <main className="gate">
      <section>
        {verified ? (
          <h1 role="status">身份已验证，请返回原页面核对并提交</h1>
        ) : failed ? (
          <>
            <h1>身份验证未完成</h1>
            <div className="feedback" role="alert">
              请返回门户核对当前身份
            </div>
            <Button type="primary" href="/">
              返回门户
            </Button>
          </>
        ) : (
          <div className="feedback" role="status">
            <Spin size="small" />
            正在验证身份
          </div>
        )}
      </section>
    </main>
  )
}

export function IdentityActions({ workspace }: { workspace: Workspace }) {
  const {
    session: { csrf, actor },
    signal,
  } = workspace
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState<Identity[]>([])
  const [after, setAfter] = useState<string>()
  const [target, setTarget] = useState<string>()
  const [busy, setBusy] = useState<"page" | "auth" | "link">()
  const [error, setError] = useState("")
  async function list(cursor?: string) {
    if (busy) return
    if (!cursor) {
      setItems([])
      setTarget(undefined)
      setAfter(undefined)
    }
    setBusy("page")
    setError("")
    setOpen(true)
    try {
      const { data } = await api.identities(
        csrf,
        AbortSignal.any([signal, AbortSignal.timeout(20000)]),
        cursor
      )
      if (signal.aborted) return
      if (data) {
        setItems((previous) => (cursor ? [...previous, ...data.items] : data.items))
        setAfter(data.nextAfter)
      } else setError("无法获取可切换的身份，请重试")
    } catch {
      setError("无法连接管理门户，请重试")
    } finally {
      setBusy(undefined)
    }
  }
  async function start(member?: string) {
    if (busy) return
    setError("")
    setBusy(member ? "auth" : "link")
    try {
      const abort = AbortSignal.any([signal, AbortSignal.timeout(20000)])
      const { data } = member
        ? await api.switchIdentity(csrf, abort, member)
        : await api.link(csrf, abort)
      if (signal.aborted) return
      if (data) {
        location.assign(data.authorizationUrl)
        return
      }
      setError(member ? "身份不可用，请重新选择" : "无法打开账号绑定，请重试")
    } catch {
      setError("无法连接管理门户，请重试")
    }
    setBusy(undefined)
  }
  const alternatives = items.filter((item) => item.memberId !== actor.memberId)
  return (
    <>
      <div className="identity-actions">
        <Button loading={busy === "link"} disabled={!!busy} onClick={() => void start()}>
          绑定登录方式
        </Button>
        <Button disabled={!!busy} onClick={() => void list()}>
          切换身份
        </Button>
      </div>
      <div className="identity-feedback" role="alert">
        {!open && error}
      </div>
      <Modal
        open={open}
        title="切换身份"
        okText="切换"
        cancelText="取消"
        okButtonProps={{ disabled: !target || !!busy }}
        confirmLoading={busy === "auth"}
        onCancel={() => {
          if (busy !== "auth") {
            setOpen(false)
            setError("")
          }
        }}
        onOk={() => void start(target)}
      >
        <div className="identity-choices">
          {alternatives.length > 0 && (
            <Radio.Group
              aria-label="管理员身份"
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            >
              {alternatives.map((item) => (
                <Radio key={item.memberId} value={item.memberId}>
                  <strong>{item.displayName}</strong> ·{" "}
                  {item.platform ? "平台管理员" : "组织管理员"}
                  <span>{item.organizationName}</span>
                  <code>{item.memberId}</code>
                </Radio>
              ))}
            </Radio.Group>
          )}
          {!busy && !error && !alternatives.length && !after && (
            <p role="status">暂无其他可切换的身份</p>
          )}
          {busy === "page" ? (
            <div role="status">
              <Spin size="small" /> 正在读取身份
            </div>
          ) : (
            after && <Button onClick={() => void list(after)}>加载更多</Button>
          )}
          {error && <Alert showIcon type="error" title={error} />}
        </div>
      </Modal>
    </>
  )
}

import { SearchOutlined, UserAddOutlined, UserOutlined } from "@ant-design/icons"
import { Alert, Avatar, Button, Flex, Input, Modal, Radio, Spin, Tag, Typography, theme } from "antd"
import { useEffect, useState } from "react"
import { browserAPI, type Accounts, type Identity } from "./bff.ts"
import type { Controls, Workspace } from "./session.ts"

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

export const addAccount = "/auth/login?add=1&returnTo=%2F%3FaccountAdded%3D1"

export function SavedAccounts({ controls, close }: { controls: Controls; close: () => void }) {
  const { token } = theme.useToken()
  const [showIds, setShowIds] = useState(false)
  const [list, setList] = useState<Accounts>()
  const [query, setQuery] = useState("")
  const [busy, setBusy] = useState<string>()
  const [error, setError] = useState("")
  const [retry, reload] = useState(0)
  useEffect(() => {
    const request = new AbortController()
    async function read() {
      setError("")
      try {
        const { data, response } = await api.accounts(
          AbortSignal.any([request.signal, AbortSignal.timeout(20000)])
        )
        if (request.signal.aborted) return
        if (data) setList(data)
        else if (response.status === 401) setError("暂无已登录的账号")
        else setError("无法读取账号，请重试")
      } catch {
        if (!request.signal.aborted) setError("无法连接管理门户，请重试")
      }
    }
    void read()
    return () => request.abort()
  }, [retry])

  async function activate(id: string) {
    if (!list || busy) return
    setBusy(id)
    setError("")
    try {
      const { response } = await api.activate(list.csrf, AbortSignal.timeout(20000), id)
      if (response.status === 204) return controls.switched()
      setError("无法切换到此账号，请重新登录或选择其他账号")
    } catch {
      setError("无法确认切换结果，请核对当前账号")
      controls.retry()
    }
    setBusy(undefined)
  }

  const filter = query.trim().toLowerCase()
  const items = list?.items.filter((item) =>
    [item.displayName, item.organizationName, item.organizationId, item.memberId].some((value) =>
      value?.toLowerCase().includes(filter)
    )
  )
  // Keep identical labels distinguishable even after a search narrows the list.
  const label = (item: Accounts["items"][number]) =>
    JSON.stringify([item.displayName, item.organizationName])
  const groups = Map.groupBy(list?.items ?? [], label)
  return (
    <Modal
      open
      title="切换账号"
      getContainer={false}
      onCancel={() => !busy && close()}
      footer={
        <Flex justify="space-between" gap="small" wrap>
          <Button icon={<UserAddOutlined />} disabled={!!busy} href={addAccount}>添加账号</Button>
          <Button disabled={!!busy} onClick={close}>取消</Button>
        </Flex>
      }
    >
      <Flex vertical gap="small">
        <Flex gap="small" align="center">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            aria-label="搜索账号"
            placeholder="姓名、组织或 ID"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <Button type="link" aria-pressed={showIds} onClick={() => setShowIds(!showIds)}>
            {showIds ? "隐藏 ID" : "显示 ID"}
          </Button>
        </Flex>
        <div className="identity-choices">
          {!list && !error && <Spin size="small" />}
          {items?.length === 0 && <span role="status">{filter ? "没有匹配的账号" : "暂无可切换的账号"}</span>}
          {items?.map((item, index) => {
            const ambiguous = (groups.get(label(item))?.length ?? 0) > 1
            const organization = item.organizationName || "组织 " + item.organizationId.slice(0, 8)
            return (
              <Flex
                key={item.memberId}
                vertical
                gap="small"
                style={{
                  paddingBlock: token.paddingSM,
                  borderTop: index ? "1px solid " + token.colorSplit : undefined,
                  overflowWrap: "anywhere",
                }}
              >
                <Flex align="center" gap="small">
                  <Avatar
                    aria-hidden
                    style={{ backgroundColor: token.colorPrimaryBg, color: token.colorPrimary, flex: "none" }}
                  >
                    {Array.from(item.displayName)[0] || <UserOutlined />}
                  </Avatar>
                  <Flex vertical flex={1} style={{ minWidth: 0 }}>
                    <Typography.Text strong><bdi>{item.displayName}</bdi></Typography.Text>
                    <Typography.Text type="secondary"><bdi>{organization}</bdi></Typography.Text>
                    {item.needsCheck && <Typography.Text type="warning">需验证权限</Typography.Text>}
                  </Flex>
                  {item.active ? (
                    <Tag color="blue">当前</Tag>
                  ) : (
                    <Button
                      aria-label={`切换到 ${item.displayName} · ${organization}${ambiguous ? " · " + item.memberId : ""}`}
                      disabled={!!busy}
                      loading={busy === item.memberId}
                      onClick={() => void activate(item.memberId)}
                    >
                      切换
                    </Button>
                  )}
                </Flex>
                {showIds && <Typography.Text type="secondary">组织 ID {item.organizationId}</Typography.Text>}
                {(showIds || ambiguous) && <Typography.Text type="secondary">成员 ID {item.memberId}</Typography.Text>}
              </Flex>
            )
          })}
        </div>
        {error && (
          <Alert
            type="error"
            showIcon
            title={error}
            action={!list ? <Button size="small" onClick={() => reload(retry + 1)}>重试</Button> : undefined}
          />
        )}
        <Typography.Text type="secondary">
          切换会清除本浏览器所有门户标签页中未提交的内容。
        </Typography.Text>
      </Flex>
    </Modal>
  )
}

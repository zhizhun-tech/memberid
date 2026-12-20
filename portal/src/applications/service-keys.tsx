import { Alert, Button, Flex, Input, InputNumber, Modal, Tag } from "antd"
import { useState } from "react"
import { Identifier, useQuery, useReview, uuid, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import { fingerprint, keyActions, statuses } from "./service-values.ts"
import * as api from "./service-api.ts"

type Keys = Models["ServiceKeyReview"]
type Invitation = Models["ServiceEnrollment"]

function PublicKey({ submit, stage }: {
  submit: (key: string, digest: string, minutes: number) => void
  stage?: boolean
}) {
  const [minutes, setMinutes] = useState<number | null>(10)
  const [error, show] = useState("")
  return (
    <form className="app-fields" onSubmit={async (event) => {
      event.preventDefault()
      const form = event.currentTarget
      const value = String(new FormData(form).get("pem")).trim()
      const hash = await fingerprint(value)
      if (!form.isConnected || value !== String(new FormData(form).get("pem")).trim()) return
      if (!hash) return show("请仅粘贴 P-256 公钥（PUBLIC KEY），不要粘贴私钥")
      show("")
      submit(value, hash, minutes ?? 0)
    }}>
      <label>安装端公钥（P-256 PEM）
        <Input.TextArea name="pem" autoComplete="off" rows={4} required maxLength={1024} />
      </label>
      {stage && <label>新旧密钥并行时间（分钟）
        <InputNumber min={1} max={60} precision={0} value={minutes} onChange={setMinutes} />
      </label>}
      <Flex wrap gap="small">
        <Button type="primary" htmlType="submit" disabled={stage && !minutes}>核对公钥指纹</Button>
        <span role="alert" className="app-danger">{error}</span>
      </Flex>
    </form>
  )
}

function KeyImpact({ item }: { item: Keys }) {
  return (
    <div className="app-preview">
      <Identifier name={item.displayName + " · 客户端"} id={item.clientId} />
      <Identifier name="控制组织" id={item.organizationId} />
      {item.serviceAccountId
        ? <Identifier name="服务账号" id={item.serviceAccountId} />
        : <span>影响范围　{item.affectedOrganizations} 个组织 · {item.directIdentities} 个应用身份 · {item.trustedAccounts} 个托管账号 · {item.managementIdentities} 个管理授权</span>}
      {item.permissions?.map((p) => <Identifier key={p.resourceId + p.scope} name={p.resourceUri} id={p.resourceId + "/" + p.scope} />)}
      <span>当前认证方式　{item.method}</span>
    </div>
  )
}

export function ServiceKeys({ workspace, organizationId: org, id, account, changed }: Scope & {
  id: string
  account?: boolean
  changed?: () => void
}) {
  const load = account ? api.getAccountKeys(org, id) : api.getAppKeys(org, id)
  const { data: item, status, reload } = useQuery(workspace, org + id, load)
  const { review, feedback } = useReview(workspace)
  function act(item: Keys, title: string, change: Omit<Models["ServiceKeyChange"], "expectedReview">, digest: string) {
    const body = { ...change, expectedReview: item.review }
    review(title,
      <>
        <KeyImpact item={item} />
        <Identifier name="SHA-256 指纹" id={digest} />
        {change.keyId && <Identifier name="密钥 ID" id={change.keyId} />}
        {change.overlapMinutes && <p>旧密钥将在 {change.overlapMinutes} 分钟后失效。</p>}
        {item.method === "client_secret_basic" && <Alert type="warning" title="登记后服务调用必须签名，无法恢复共享密钥认证。" />}
        {item.trustedAccounts > 0 && <Alert type="warning" title="此应用的有效密钥可用于所有已批准的托管关系。轮换保留现有授权。" />}
        {change.operation === "compromise" && <Alert type="error" title="此密钥签发的令牌将不能通过在线校验。" />}
        {change.operation === "retire" && <Alert type="warning" title="使用此密钥的新请求将立即失败。" />}
      </>,
      account ? api.changeAccountKey(org, id, body) : api.changeAppKey(org, id, body),
      load, (fresh) => fresh.review === item.review, () => { reload(); changed?.() }, reload)
  }
  if (!item) return status
  const actions = keyActions(item)
  return (
    <section aria-label="服务凭据">
      <Flex align="center" justify="space-between" wrap>
        <h3>服务凭据</h3><Button onClick={reload}>刷新凭据</Button>
      </Flex>
      <KeyImpact item={item} />
      {item.keys.map((key) => (
        <div className="app-fields" key={key.id}>
          <Identifier name={"密钥 · " + statuses[key.status]} id={key.id} />
          <Identifier name="SHA-256 指纹" id={key.fingerprint} />
          <span>登记于 {new Date(key.createdAt).toLocaleString()} · {key.retireAt ? "截止 " + new Date(key.retireAt).toLocaleString() : "未设退役时间"}</span>
          <Flex wrap gap="small">
            {actions.cancel === key.id && <Button onClick={() => act(item, "取消轮换", { operation: "cancel", keyId: key.id }, key.fingerprint)}>取消轮换</Button>}
            {["overlap","active"].includes(key.status) && <Button danger onClick={() => act(item, "退役密钥", { operation: "retire", keyId: key.id }, key.fingerprint)}>退役密钥</Button>}
            {key.status !== "compromised" && <Button danger onClick={() => act(item, "标记密钥泄露", { operation: "compromise", keyId: key.id }, key.fingerprint)}>标记泄露</Button>}
          </Flex>
        </div>
      ))}
      {!item.available && <Tag>客户端不可用</Tag>}
      {actions.add && <PublicKey key={item.review} stage={actions.stage} submit={(publicKey, hash, minutes) =>
        act(item, actions.stage ? "轮换服务密钥" : "登记服务公钥",
          actions.stage ? { operation: "stage", publicKey, overlapMinutes: minutes } : { operation: "register", publicKey }, hash)
      } />}
      {feedback}
    </section>
  )
}

function Receipt({ item }: { item: Invitation }) {
  return (
    <div className="app-preview">
      <Identifier name={item.displayName + " · " + statuses[item.status]} id={item.requestId} />
      <Identifier name="发起管理员" id={item.administratorId} />
      <Identifier name="公钥指纹" id={item.fingerprint} />
      {item.serviceAccountId && <Identifier name="服务账号" id={item.serviceAccountId} />}
      {item.clientId && <Identifier name="直属客户端" id={item.clientId} />}
      {item.keyId && <Identifier name="密钥 ID" id={item.keyId} />}
      <span>邀请截止　{new Date(item.expiresAt).toLocaleString()}</span>
      {item.permissions.map((p) => <Identifier key={p.resourceId + p.scope} name={p.resourceUri} id={p.scope} />)}
    </div>
  )
}

function Activate({ workspace, organizationId: org, id, activated }: Scope & { id: string; activated?: () => void }) {
  const load = api.getEnrollment(org, id)
  const { data: item, reload, status } = useQuery(workspace, org + id, load)
  const { review, feedback } = useReview(workspace)
  const [proof, edit] = useState("")
  const [digest, confirm] = useState("")
  function act(item: Invitation, activate: boolean) {
    const clear = () => { edit(""); confirm(""); reload() }
    review(activate ? "激活安装" : "取消安装登记", <Receipt item={item} />,
      api.enroll(org, id, activate
        ? { operation: "activate", expectedReview: item.review, fingerprint: digest, proof }
        : { operation: "cancel", expectedReview: item.review }),
      load, (fresh) => fresh.review === item.review && fresh.status === "pending",
      () => { clear(); if (activate) activated?.() }, clear)
  }
  return (
    <>
      {status}
      {item && <Receipt item={item} />}
      {item?.status === "pending" && item.administratorId !== workspace.session.actor.memberId && (
        <Button danger onClick={() => act(item, false)}>取消登记</Button>
      )}
      {item?.status === "pending" && item.administratorId === workspace.session.actor.memberId && (
        <div className="app-fields">
          <label>安装端显示的公钥指纹
            <Input value={digest} autoComplete="off" onChange={(e) => confirm(e.target.value.trim())} />
          </label>
          <label>安装端签名（Base64URL）
            <Input value={proof} autoComplete="off" onChange={(e) => edit(e.target.value.trim())} />
          </label>
          <Flex gap="small" wrap>
            <Button type="primary" disabled={digest !== item.fingerprint || !/^[\w-]+$/.test(proof)} onClick={() => act(item, true)}>激活安装</Button>
            <Button danger onClick={() => act(item, false)}>取消登记</Button>
            <Button onClick={reload}>刷新状态</Button>
            {digest && digest !== item.fingerprint && <span role="alert">指纹不匹配</span>}
          </Flex>
        </div>
      )}
      {feedback}
    </>
  )
}

export function Enrollment(props: Scope & { account?: Models["ServiceAccount"]; activated?: () => void }) {
  const { workspace, organizationId: org, account } = props
  const [id, open] = useState("")
  const [lookup, setLookup] = useState("")
  const [name, setName] = useState("")
  const [requestId, newRequest] = useState(() => crypto.randomUUID())
  const [invitation, display] = useState<Invitation>()
  const { review, feedback } = useReview(workspace)
  function prepare(publicKey: string, hash: string) {
    const displayName = account?.displayName ?? name.trim()
    review("登记安装",
      <div className="app-preview">
        <Identifier name={displayName + " · 所属组织"} id={org} />
        {account && <Identifier name="服务账号" id={account.id} />}
        <Identifier name="公钥指纹" id={hash} />
        <Identifier name="登记 ID" id={requestId} />
      </div>,
      api.enroll(org, requestId, account
        ? { operation: "prepare", serviceAccountId: account.id, publicKey }
        : { operation: "prepare", displayName, publicKey }),
      account ? api.getAccount(org, account.id) : api.listAccounts(org),
      (data: Models["ServiceAccount"] | Models["ServiceAccountPage"]) => !account || ("revision" in data && data.revision === account.revision),
      (result) => {
        if (result.challenge) display(result)
        open(result.requestId)
      })
  }
  if (id) return (
    <>
      <Button onClick={() => { open(""); display(undefined); newRequest(crypto.randomUUID()) }}>返回安装登记</Button>
      <Activate {...props} key={id} id={id} />
      {invitation?.challenge && (
        <Modal open footer={null} title="将一次性挑战交给安装端" onCancel={() => display(undefined)}>
          <Alert type="warning" title="仅显示一次。请通过安全渠道交付，关闭后无法再次查看。" />
          <Identifier name="登记 ID" id={id} />
          <Identifier name="待签名内容" id={invitation.challenge} />
          <Button type="primary" onClick={() => display(undefined)}>已交付</Button>
        </Modal>
      )}
    </>
  )
  return (
    <>
      {!account && <form className="app-fields" onSubmit={(e) => { e.preventDefault(); open(lookup) }}>
        <label>已有登记 ID<Input value={lookup} onChange={(e) => setLookup(e.target.value.trim())} /></label>
        <div><Button htmlType="submit" disabled={!uuid.test(lookup)}>查询登记</Button></div>
      </form>}
      <Identifier name="新登记 ID" id={requestId} />
      {account ? <Identifier name={account.displayName} id={account.id} /> :
        <label>新服务账号名称<Input value={name} onChange={(e) => setName(e.target.value)} maxLength={128} /></label>}
      {(account || name.trim()) && <PublicKey submit={prepare} />}
      {feedback}
    </>
  )
}

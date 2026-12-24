import { Alert, Button, Checkbox, Flex, Input, Tag } from "antd"
import { useState } from "react"
import { message, useRead } from "../people.tsx"
import type { Problem } from "../bff.ts"
import { Identifier, useQuery, useReview, uuid, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import * as api from "./service-api.ts"
import { routeStatus, statuses, usable } from "./service-values.ts"

type Access = Models["ServiceAccessReview"]
type Grant = Models["ServiceGrantReview"]
type Decision = Models["ServiceGrantDecision"]
type Target = Scope & { account?: string; changed?: () => void }

function AccessDetails({ item }: { item: Access }) {
  return (
    <div className="app-preview">
      <Identifier name={item.clientName + " · 应用"} id={item.clientId} />
      <Identifier name={item.controllerName + " · 控制组织"} id={item.controllerId} />
      <Identifier name="使用组织" id={item.organizationId} />
      {item.applicationIdentityId && <Identifier name="应用身份" id={item.applicationIdentityId} />}
      {item.serviceAccountId && <Identifier name={item.serviceAccountName + " · 服务账号"} id={item.serviceAccountId} />}
      {item.bindingId && <Identifier name="托管信任 ID" id={item.bindingId} />}
      <strong>批准后可用的应用权限</strong>
      {item.permissions.map((p) => <Identifier key={p.resourceId + p.scope} name={p.resourceUri} id={p.resourceId + "/" + p.scope} />)}
      {!item.permissions.length && <span>暂无共同获批的权限</span>}
    </div>
  )
}

export function ServiceAccess(props: Target & { initial?: string }) {
  const [value, edit] = useState(props.initial ?? "")
  const [id, select] = useState(value)
  return (
    <>
      <form className="app-fields" onSubmit={(e) => { e.preventDefault(); select(value) }}>
        <label>{props.account ? "托管应用 ID" : "应用 ID"}
          <Input value={value} onChange={(e) => { edit(e.target.value.trim()); select("") }} />
        </label>
        <div><Button disabled={!uuid.test(value)} htmlType="submit">{props.account ? "查询托管信任" : "查询应用身份"}</Button></div>
      </form>
      {id && <AccessEditor {...props} key={id} id={id} />}
    </>
  )
}

function AccessEditor({ workspace, organizationId: org, account, changed, id }: Target & { id: string }) {
  const load = account ? api.getHost(org, account, id) : api.getAccess(org, id)
  const { data: item, status, reload } = useQuery(workspace, org + id + account, load)
  const { review, feedback } = useReview(workspace)
  if (!item) return status
  const title = account ? item.enabled ? "撤回托管信任" : "批准托管信任" : item.enabled ? "停用应用身份服务访问" : "启用应用身份服务访问"
  const body = { expectedReview: item.review, enabled: !item.enabled }
  const refresh = () => { reload(); changed?.() }
  return (
    <>
      <Tag>{!item.enabled ? account ? "未授权托管" : "未启用" : item.available ? "已批准" : "已批准 · 当前不可用"}</Tag>
      <AccessDetails item={item} />
      <Flex gap="small" wrap>
        {(item.available || item.enabled) && <Button danger={item.enabled} type="primary" onClick={() =>
          review(title, <>
            <AccessDetails item={item} />
            {account && !item.enabled && <Alert type="warning" title="应用可使用双方共同获批的账号权限。以后扩权或轮换应用密钥也会影响此关系。" />}
            {item.enabled && <Alert type="warning" title="依赖此关系的调用和成员委托将无法通过在线校验。" />}
          </>, account ? api.setHost(org, account, id, body) : api.setAccess(org, id, body),
          load, (next) => next.review === item.review, refresh, refresh)
        }>{title}</Button>}
        <Button onClick={refresh}>刷新状态</Button>
      </Flex>
      {feedback}
      {!account && item.applicationIdentityId && <IdentityActivity workspace={workspace} organizationId={org} id={item.applicationIdentityId} />}
    </>
  )
}

function IdentityActivity({ organizationId: org, workspace, id }: Scope & { id: string }) {
  const { data, status } = useQuery(workspace, org + id, api.getActivity(org, id))
  return data ? <Activity item={data} /> : status
}

export function Activity({ item, impact, onHost }: {
  item: Models["ServiceActivity"]
  impact?: boolean
  onHost?: (client: string) => void
}) {
  return (
    <div className="app-fields">
      <Identifier name={item.displayName + " · " + statuses[item.status]} id={item.subjectId} />
      <Identifier name="所属组织" id={item.organizationId} />
      {!item.routes.length && <span>尚无客户端或托管信任</span>}
      {item.routes.map((p) => (
        <div className="app-preview" key={p.clientId}>
          <Identifier name={p.clientName + " · " + routeStatus(p)} id={p.clientId} />
          <Identifier name="客户端控制组织" id={p.controllerId} />
          {p.bindingId && <Identifier name="托管信任 ID" id={p.bindingId} />}
          <span>凭据　{{ key: "签名密钥", secret: "应用密钥", missing: "未登记", expired: "已失效" }[p.credential]}</span>
          {p.permissions.map((v) =>
            <Identifier key={v.resourceId + v.scope} name={v.resourceUri + " · " + (usable(p) ? "可用" : "已批准，当前不可用")} id={v.resourceId + "/" + v.scope} />
          )}
          {p.bindingId && onHost && <div><Button onClick={() => onHost(p.clientId)}>管理托管信任</Button></div>}
        </div>
      ))}
      {!impact && <section>
        <h3>最近签发</h3>
        {!item.recent.length && <span>暂无记录</span>}
        {item.recent.map((e) => (
          <div className="app-preview" key={e.id}>
            <Identifier name={(e.memberId ? "代表成员" : "自主调用") + " · " + new Date(e.issuedAt).toLocaleString()} id={e.id} />
            {e.memberId && <Identifier name="成员" id={e.memberId} />}
            <Identifier name="执行身份" id={item.subjectId} />
            <Identifier name="认证客户端" id={e.clientId} />
            {e.initiatingClientId && <Identifier name="发起应用" id={e.initiatingClientId} />}
            {e.sourceId && <Identifier name="来源 API" id={e.sourceId} />}
            {e.bindingId && <Identifier name="托管信任" id={e.bindingId} />}
            {e.delegationId && <Identifier name="委托" id={e.delegationId} />}
            {e.policyId && <Identifier name={e.presentation === "browser" ? "浏览器委托" : "后台委托"} id={e.policyId} />}
            {e.keyId && <Identifier name="签名密钥" id={e.keyId} />}
            {e.decisionIds?.map((id) => <Identifier key={id} name="个人授权" id={id} />)}
            <Identifier name="目标 API 权限" id={e.permissions.join("、")} />
            <span>{e.revokedAt ? "已撤销 " + new Date(e.revokedAt).toLocaleString() : "签发时有效期至 " + new Date(e.expiresAt).toLocaleString()}</span>
          </div>
        ))}
      </section>}
    </div>
  )
}

export const authorities = { resource: "API 所有方提供权限", client: "客户端控制方选择权限", consumer: "使用组织批准客户端权限", subject: "使用组织授予身份权限" }
const recipients = { serviceClient: "直属客户端", oidcApplication: "应用", serviceAccount: "服务账号", applicationIdentity: "应用身份" }

function describe(error?: Problem) {
  return error?.status === 404 ? "当前没有可审的权限，请核对 ID、托管信任和上游 API 审批" : message(error)
}

export function Impact({ item }: { item: Grant }) {
  return (
    <div className="app-preview">
      <Identifier name={item.displayName + " · " + recipients[item.recipientKind]} id={item.recipientId} />
      <Identifier name="控制组织" id={item.controllerId} />
      <Identifier name={item.resourceName + " · " + item.resourceUri} id={item.resourceId} />
      <Identifier name="API 所有方" id={item.resourceOwnerId} />
      <Identifier name="操作组织" id={item.organizationId} />
      {item.paths.map((p) => (
        <div className="app-preview" key={p.clientId + p.subjectId}>
          <Identifier name={p.clientName + " · 客户端"} id={p.clientId} />
          <Identifier name={p.subjectName + " · 执行身份"} id={p.subjectId} />
          {p.bindingId && <Identifier name="托管信任" id={p.bindingId} />}
          <span>客户端获批　{p.approved.join("、") || "无"}</span>
          <span>身份获批　{p.granted.join("、") || "无"}</span>
          <span>有效授权　{p.available ? p.effective.join("、") || "无" : "当前不可用"}</span>
        </div>
      ))}
    </div>
  )
}

function EditGrant({ decision, item, save }: {
  decision: Decision
  item: Grant
  save: (decision: Decision, scopes: string[]) => void
}) {
  const [scopes, set] = useState(decision.scopes)
  const same = scopes.length === decision.scopes.length && scopes.every((s) => decision.scopes.includes(s))
  return (
    <section className="app-fields">
      <strong>{authorities[decision.authority]}</strong>
      <Checkbox.Group value={scopes} onChange={set}
        options={decision.allowed.map((name) => ({ value: name, label: name + " · " + (item.available.find((s) => s.name === name)?.description ?? "") }))} />
      <div><Button type="primary" disabled={same} danger={!scopes.length} onClick={() => save(decision, scopes)}>{scopes.length ? "核对变更" : "撤回全部权限"}</Button></div>
    </section>
  )
}

function GrantEditor({ workspace, organizationId: org, id, resource }: Scope & { id: string; resource: string }) {
  const load = api.getGrant(org, id, resource)
  const { data: item, status, reload } = useRead(workspace, org + id + resource, (signal) => load(workspace.session.csrf, signal), describe)
  const { review, feedback } = useReview(workspace)
  if (!item) return status
  return (
    <>
      <Impact item={item} />
      <Button onClick={reload}>刷新权限</Button>
      {item.decisions.map((d) => (
        <EditGrant key={item.review + d.authority} item={item} decision={d} save={({ authority, scopes: previous }, scopes) =>
          review(authorities[authority],
            <>
              <Impact item={item} />
              <p>变更前　{previous.join("、") || "无"}</p>
              <p>变更后　{scopes.join("、") || "无"}</p>
              {authority === "subject" && item.paths.some((p) => p.bindingId) &&
                <Alert type="warning" title="扩大账号授权将同时扩大已获对应权限的受信任应用的访问范围。" />}
              {["resource", "client"].includes(authority) && previous.some((s) => !scopes.includes(s)) &&
                <Alert type="warning" title="撤回将影响所有依赖该权限的使用组织。恢复后需要重新审批。" />}
            </>, api.setGrant(org, id, resource, { authority, scopes, expectedReview: item.review }),
            load, (next) => next.review === item.review, reload, reload)
        } />
      ))}
      {feedback}
    </>
  )
}

export function ServiceGrants(props: Scope) {
  const [id, edit] = useState("")
  const [resource, setResource] = useState("")
  const [show, view] = useState(false)
  return (
    <>
      <form className="app-fields" onSubmit={(e) => { e.preventDefault(); view(true) }}>
        <div className="app-grid">
          <label>客户端或服务身份 ID<Input value={id} onChange={(e) => { edit(e.target.value.trim()); view(false) }} /></label>
          <label>API 资源 ID<Input value={resource} onChange={(e) => { setResource(e.target.value.trim()); view(false) }} /></label>
        </div>
        <div><Button htmlType="submit" disabled={!uuid.test(id) || !uuid.test(resource)}>查询应用权限</Button></div>
      </form>
      {show && <GrantEditor {...props} id={id} resource={resource} />}
    </>
  )
}

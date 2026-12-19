import { Button, Checkbox, Empty, Input, Select, Tabs, Tag } from "antd"
import { useState } from "react"
import type { operations } from "../../contracts/generated/bff.js"
import {
  client,
  headers,
  organization,
  useRead,
  useCursor,
  type Scope,
  type People,
} from "./people.tsx"

type ManagementQuery = NonNullable<operations["listManagementEvents"]["parameters"]["query"]>
type AuthQuery = NonNullable<operations["listAuthenticationEvents"]["parameters"]["query"]>
type FilterScope = Scope & { global?: boolean }
const authEvents = "/bff/v1/authentication-events"
const orgEvents = `${organization}/authentication-events` as const
const actions = {
  "group.create": "新建成员组",
  "group.update": "修改成员组",
  "group.delete": "删除成员组",
  "group.member": "成员关系",
  "group.member.add": "加入成员组",
  "group.member.remove": "移出成员组",
}
const types = {
  "sms.send": "发送短信",
  "authentication.verify": "验证身份",
  "oidc.grant.issue": "签发授权",
  "oidc.token.exchange": "交换令牌",
  "saml.request": "SAML 请求",
  "saml.assertion.issue": "签发 SAML 断言",
  "saml.request.reuse": "重复 SAML 请求",
  "oidc.authorizationCode.reuse": "重复使用授权码",
  "oidc.refreshToken.reuse": "重复使用刷新令牌",
  "session.revoke": "撤销会话",
  "grant.revoke": "撤销授权",
}
const outcomes = { succeeded: "成功", rejected: "拒绝", failed: "失败", detected: "已检测" }
const methods = { sms: "短信", pwd: "密码", feishu: "飞书", dingtalk: "钉钉" }
function options(labels: Record<string, string>) {
  return Object.entries(labels).map(([value, label]) => ({ value, label }))
}
const label = (labels: Record<string, string>, key: string) => labels[key] ?? key
function time(value: string) {
  return new Date(value).toLocaleString()
}
function compact<T extends object>(draft: T): T {
  return Object.fromEntries(
    Object.entries(draft)
      .map(([k, v]) => [k, typeof v === "string" ? v.trim() : v])
      .filter(([, v]) => v !== undefined && v !== "")
  ) as T
}

export default function History(scope: Scope) {
  const [global, choose] = useState(false)
  return (
    <div className="people-section">
      <div className="people-title">
        <h2>操作记录</h2>
        {scope.workspace.session.actor.platform && (
          <Checkbox checked={global} onChange={(e) => choose(e.target.checked)}>
            跨组织
          </Checkbox>
        )}
      </div>
      <Tabs
        key={String(global)}
        destroyOnHidden
        items={[
          {
            key: "management",
            label: "管理记录",
            children: <ManagementHistory {...scope} global={global} />,
          },
          {
            key: "auth",
            label: "身份验证记录",
            children: <AuthenticationHistory {...scope} global={global} />,
          },
        ]}
      />
    </div>
  )
}

export function ManagementHistory({
  workspace,
  organizationId,
  global,
  memberId,
  groupId,
}: FilterScope & { memberId?: string; groupId?: string }) {
  const [draft, edit] = useState<ManagementQuery>({})
  const [filters, apply] = useState<ManagementQuery>({})
  const cursor = useCursor()
  const { data, status, reload } = useRead(
    workspace,
    JSON.stringify([filters, cursor.after]),
    (signal) =>
      client.GET("/bff/v1/events", {
        params: {
          header: headers(workspace),
          query: {
            ...filters,
            memberId: memberId ?? filters.memberId,
            groupId: groupId ?? filters.groupId,
            organizationId: global ? undefined : organizationId,
            before: cursor.after ? Number(cursor.after) : undefined,
          },
        },
        signal,
      })
  )
  const page = data?.items ?? []
  function search(query: ManagementQuery) {
    edit(query)
    apply(compact(query))
    cursor.reset()
    reload()
  }
  return (
    <>
      <form
        className="people-tools"
        onSubmit={(e) => {
          e.preventDefault()
          search(draft)
        }}
      >
        {!groupId && (
          <label className="people-label grow">
            成员组 ID
            <Input
              allowClear
              value={draft.groupId ?? ""}
              onChange={(e) => edit({ ...draft, groupId: e.target.value })}
            />
          </label>
        )}
        {!memberId && (
          <label className="people-label grow">
            成员 ID
            <Input
              allowClear
              value={draft.memberId ?? ""}
              onChange={(e) => edit({ ...draft, memberId: e.target.value })}
            />
          </label>
        )}
        <label className="people-label">
          成员组操作
          <Select
            allowClear
            value={draft.action}
            placeholder="全部操作"
            options={options(actions)}
            onChange={(action) => edit({ ...draft, action })}
          />
        </label>
        <Button htmlType="submit">查询记录</Button>
      </form>
      <div className="people-section">
        {status}
        {data && !page.length && <Empty description="暂无管理记录" />}
        {page.map((row) => (
          <details key={row.id} className="people-event">
            <summary>
              {time(row.createdAt)} · <strong>{label(actions, row.action)}</strong> ·{" "}
              {row.snapshot.targetName || row.memberId || row.groupId || row.organizationId}
            </summary>
            <p>
              操作人　{row.snapshot.actorName} · {row.actor}
            </p>
            <p>
              组织　{row.snapshot.organizationName} · {row.organizationId}
            </p>
            <p>
              记录编号　{row.id} · {row.action}
            </p>
            <div className="people-tools">
              {row.memberId && (
                <Button disabled={!!memberId} onClick={() => search({ memberId: row.memberId })}>
                  成员 {row.memberId}
                </Button>
              )}
              {row.groupId && (
                <Button disabled={!!groupId} onClick={() => search({ groupId: row.groupId })}>
                  成员组 {row.groupId}
                </Button>
              )}
            </div>
            {row.snapshot.callingClientId && <p>调用方 ID　{row.snapshot.callingClientId}</p>}
            {row.snapshot.requestId && <p>请求 ID　{row.snapshot.requestId}</p>}
            {row.links?.providerId && <p>身份源 ID　{row.links.providerId}</p>}
            {row.links?.applicationId && <p>应用 ID　{row.links.applicationId}</p>}
            {row.snapshot.confirmedImpact && (
              <p>
                已确认影响 {row.snapshot.confirmedImpact.affectedMembers} 名成员，剩余{" "}
                {row.snapshot.confirmedImpact.remainingAdministrators} 名管理员
              </p>
            )}
            {row.previous && (
              <>
                <strong>变更前</strong>
                <pre>{JSON.stringify(row.previous, null, 2)}</pre>
              </>
            )}
            {row.changes && (
              <>
                <strong>变更内容</strong>
                <pre>{JSON.stringify(row.changes, null, 2)}</pre>
              </>
            )}
          </details>
        ))}
        {data && cursor.controls(page.length === 50 ? String(page.at(-1)?.id) : undefined)}
      </div>
    </>
  )
}
const fields = {
  memberId: "成员 ID",
  clientId: "客户端 ID",
  grantId: "授权 ID",
  requestId: "请求 ID",
  interactionId: "交互 ID",
}
const dateValue = (s?: string) => (s ? new Date(s).toISOString() : undefined)
function AuthenticationHistory(scope: FilterScope) {
  const { workspace, organizationId, global } = scope
  const [filters, apply] = useState<AuthQuery>({})
  const [draft, edit] = useState<AuthQuery>({})
  const [selected, select] = useState("")
  const cursor = useCursor()
  const { data, status, reload } = useRead(
    workspace,
    JSON.stringify([filters, cursor.after]),
    (signal) => {
      const params = {
        header: headers(workspace),
        query: { ...filters, after: cursor.after, limit: 20 },
      }
      return global
        ? client.GET(authEvents, { params, signal })
        : client.GET(orgEvents, { params: { ...params, path: { organizationId } }, signal })
    }
  )
  return (
    <>
      <form
        className="people-tools"
        onSubmit={(e) => {
          e.preventDefault()
          apply(compact({ ...draft, from: dateValue(draft.from), to: dateValue(draft.to) }))
          cursor.reset()
          select("")
          reload()
        }}
      >
        <label className="people-label">
          事件类型
          <Select
            allowClear
            value={draft.type}
            placeholder="全部"
            options={options(types)}
            onChange={(type) => edit({ ...draft, type })}
          />
        </label>
        <label className="people-label">
          验证方式
          <Select
            allowClear
            value={draft.method}
            placeholder="全部"
            options={options(methods)}
            onChange={(method) => edit({ ...draft, method })}
          />
        </label>
        <label className="people-label">
          结果
          <Select
            allowClear
            value={draft.outcome}
            placeholder="全部"
            options={options(outcomes)}
            onChange={(outcome) => edit({ ...draft, outcome })}
          />
        </label>
        <label className="people-label">
          开始时间
          <Input
            type="datetime-local"
            value={draft.from ?? ""}
            onChange={(e) => edit({ ...draft, from: e.target.value })}
          />
        </label>
        <label className="people-label">
          结束时间
          <Input
            type="datetime-local"
            value={draft.to ?? ""}
            onChange={(e) => edit({ ...draft, to: e.target.value })}
          />
        </label>
        {(Object.keys(fields) as (keyof typeof fields)[]).map((k) => (
          <label key={k} className="people-label grow">
            {fields[k]}
            <Input
              allowClear
              value={draft[k] ?? ""}
              onChange={(e) => edit({ ...draft, [k]: e.target.value })}
            />
          </label>
        ))}
        <Button htmlType="submit">查询事件</Button>
      </form>
      <div className="people-section">
        {status}
        {data?.items.length === 0 && <Empty description="暂无身份验证记录" />}
        {data?.items.map((event) => (
          <div key={event.eventId}>
            <div className="people-row">
              <div>
                <strong>{label(types, event.type)}</strong>{" "}
                <Tag>{label(outcomes, event.outcome)}</Tag>
                <p>
                  {time(event.occurredAt)} · {event.clientName ?? event.clientId}{" "}
                  {event.method && label(methods, event.method)}
                </p>
                {event.organizationId && (
                  <p>{data.organizationNames[event.organizationId] ?? event.organizationId}</p>
                )}
                <code>{event.eventId}</code>
              </div>
              <Button onClick={() => select(event.eventId === selected ? "" : event.eventId)}>
                {selected === event.eventId ? "收起" : "事件详情"}
              </Button>
            </div>
            {event.eventId === selected && <AuthenticationDetail {...scope} eventId={selected} />}
          </div>
        ))}
        {data && cursor.controls(data.nextAfter)}
      </div>
    </>
  )
}

const detailLabels: Partial<Record<keyof People["AuthenticationEvent"], string>> = {
  ...fields,
  eventId: "事件 ID",
  type: "类型",
  outcome: "结果",
  reasonCode: "原因",
  organizationId: "组织 ID",
  factorId: "凭据 ID",
  bindingId: "绑定 ID",
  sessionId: "会话 ID",
  delegationId: "委托 ID",
  targetResourceId: "目标资源 ID",
  providerId: "身份源 ID",
  method: "方式",
  purpose: "用途",
  trigger: "触发方式",
  causationId: "源事件 ID",
  clientName: "应用名称",
}
function AuthenticationDetail({
  workspace,
  organizationId,
  global,
  eventId,
}: FilterScope & { eventId: string }) {
  const { data, status } = useRead(workspace, eventId, (signal) => {
    const header = headers(workspace)
    return global
      ? client.GET(`${authEvents}/{eventId}`, { params: { path: { eventId }, header }, signal })
      : client.GET(`${orgEvents}/{eventId}`, {
          params: { path: { organizationId, eventId }, header },
          signal,
        })
  })
  if (!data) return status
  return (
    <div>
      <p>记录时间　{time(data.recordedAt)}</p>
      {data.actor && (
        <p>
          操作人　{data.actor.kind} · {data.actor.id}
        </p>
      )}
      {(Object.keys(detailLabels) as (keyof typeof detailLabels)[]).map(
        (k) =>
          data[k] && (
            <p key={k}>
              {detailLabels[k]}　{String(data[k])}
            </p>
          )
      )}
    </div>
  )
}

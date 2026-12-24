import { Button, Input, Select, Table, Tabs, Tag, Typography } from "antd"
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
const historyLabels = {
  ...actions,
  "domain.start": "添加域名",
  "domain.verify": "检查域名验证记录",
  "domain.discard": "放弃域名验证",
  "domain.remove": "移除已验证域名",
  "oidc.application.emailSharing.update": "更改 OIDC 应用邮箱共享",
  "oidc.application.publisher.update": "修改 OIDC 应用发布者域名",
  "saml.serviceProvider.publisher.update": "修改 SAML 应用发布者域名",
  "member.signIns.revoke": "撤销成员全部登录",
  "oidc.application.status.update": "变更 OIDC 应用启用状态",
  "applicationIdentity.serviceAccess": "应用身份服务访问",
  "serviceAccount.create": "创建服务账号",
  "serviceAccount.update": "修改服务账号",
  "serviceAccount.status.update": "变更服务账号状态",
  "serviceAccount.client.register": "注册直属客户端",
  "serviceAccount.client.disable": "停用直属客户端",
  "serviceAccount.client.enable": "启用直属客户端",
  "serviceAccount.client.retire": "退役直属客户端",
  "serviceAccount.trust": "变更托管信任",
  serviceGrantBatch: "批量审批安装实例权限",
  "serviceGrant.client": "选择应用权限",
  "serviceGrant.consumer": "组织批准客户端权限",
  "serviceGrant.resource": "API 提供权限",
  "serviceGrant.subject": "授予服务身份权限",
  "serviceKey.register": "登记服务公钥",
  "serviceKey.stage": "轮换服务公钥",
  "serviceKey.cancel": "取消公钥轮换",
  "serviceKey.retire": "退役服务公钥",
  "serviceKey.compromise": "标记密钥泄露",
  "serviceEnrollment.prepare": "发起安装登记",
  "serviceEnrollment.activate": "激活安装",
  "serviceEnrollment.cancel": "取消安装登记",
  "serviceEnrollment.rejected": "安装证明未通过",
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

export default function History({ global, ...scope }: FilterScope) {
  return (
    <div className="people-section">
      <div className="people-title">
        <h2>审计日志</h2>
        {global && <Tag>全部组织</Tag>}
      </div>
      <Tabs
        key={String(global)}
        destroyOnHidden
        items={[
          {
            key: "management",
            label: "管理日志",
            children: <ManagementHistory {...scope} global={global} />,
          },
          {
            key: "auth",
            label: "登录日志",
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
        {data && (
          <Table
            rowKey="id"
            size="middle"
            dataSource={page}
            pagination={false}
            scroll={{ x: 680 }}
            locale={{ emptyText: "暂无管理记录" }}
            columns={[
              { title: "操作时间", key: "at", render: (_, row) => time(row.createdAt) },
              { title: "操作", key: "action", render: (_, row) => label(historyLabels, row.action) },
              {
                title: "操作人",
                key: "actor",
                render: (_, row) => row.snapshot.actorName || row.actor,
              },
              {
                title: "所属组织",
                key: "org",
                hidden: !global,
                render: (_, row) => row.snapshot.organizationName || row.organizationId,
              },
              {
                title: "操作对象",
                key: "subject",
                render: (_, row) =>
                  row.snapshot.targetName || row.memberId || row.groupId || row.organizationId,
              },
            ]}
            expandable={{
              expandRowByClick: true,
              expandedRowRender: (row) => (
                <div className="people-event">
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
                      <Button
                        disabled={!!memberId}
                        onClick={() => search({ memberId: row.memberId })}
                      >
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
                </div>
              ),
            }}
          />
        )}
        {data && cursor.controls(page.length === 50 ? String(page.at(-1)?.id) : undefined)}
      </div>
    </>
  )
}
const fields = {
  memberId: "成员 ID",
  clientId: "客户端 ID",
  grantId: "授权 ID",
  requestId: "请求 ID（支持编号）",
  interactionId: "交互 ID",
}
const dateValue = (s?: string) => (s ? new Date(s).toISOString() : undefined)
function AuthenticationHistory(scope: FilterScope) {
  const { workspace, organizationId, global } = scope
  const [filters, apply] = useState<AuthQuery>({})
  const [draft, edit] = useState<AuthQuery>({})
  const [selected, select] = useState("")
  const [advanced, more] = useState(false)
  const activeFilters = Object.keys(fields).filter(
    (key) => draft[key as keyof typeof fields]
  ).length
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
        <Button type="link" onClick={() => more(!advanced)}>
          {advanced ? "收起筛选" : activeFilters ? `更多筛选 (${activeFilters})` : "更多筛选"}
        </Button>
        {advanced &&
          (Object.keys(fields) as (keyof typeof fields)[]).map((k) => (
            <label key={k} className="people-label grow">
              {fields[k]}
              <Input
                allowClear
                value={draft[k] ?? ""}
                onChange={(e) => edit({ ...draft, [k]: e.target.value })}
              />
            </label>
          ))}
        <Button type="primary" htmlType="submit">
          查询事件
        </Button>
        <Button
          onClick={() => {
            edit({})
            apply({})
            cursor.reset()
            select("")
            reload()
          }}
        >
          重置
        </Button>
      </form>
      <div className="people-section">
        {status}
        {data && (
          <Table
            rowKey="eventId"
            size="middle"
            pagination={false}
            scroll={{ x: 720 }}
            locale={{ emptyText: "暂无身份验证记录" }}
            dataSource={data.items}
            columns={[
              { title: "发生时间", key: "time", render: (_, row) => time(row.occurredAt) },
              { title: "事件", key: "event", render: (_, row) => label(types, row.type) },
              {
                title: "应用",
                key: "app",
                render: (_, row) => row.clientName ?? row.clientId ?? "—",
              },
              {
                title: "组织",
                key: "org",
                hidden: !global,
                render: (_, row) =>
                  row.organizationId
                    ? (data.organizationNames[row.organizationId] ?? row.organizationId)
                    : "—",
              },
              {
                title: "方式",
                key: "type",
                render: (_, row) => (row.method ? label(methods, row.method) : "—"),
              },
              {
                title: "结果",
                key: "outcome",
                render: (_, row) => (
                  <Tag
                    color={
                      row.outcome === "succeeded"
                        ? "success"
                        : row.outcome === "failed"
                          ? "error"
                          : "default"
                    }
                  >
                    {label(outcomes, row.outcome)}
                  </Tag>
                ),
              },
              {
                title: "操作",
                key: "details",
                render: (_, row) => (
                  <Button
                    size="small"
                    type="link"
                    onClick={() => select(row.eventId === selected ? "" : row.eventId)}
                  >
                    {selected === row.eventId ? "收起" : "事件详情"}
                  </Button>
                ),
              },
            ]}
            expandable={{
              showExpandColumn: false,
              expandedRowKeys: selected ? [selected] : [],
              expandedRowRender: (row) => (
                <>
                  <Typography.Text copyable>{row.eventId}</Typography.Text>
                  <AuthenticationDetail {...scope} eventId={row.eventId} />
                </>
              ),
            }}
          />
        )}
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
  callbackStage: "回调失败阶段",
  callbackReason: "回调失败原因",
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

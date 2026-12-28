import { Button, Empty, Input, Select, Tag } from "antd"
import { useState } from "react"
import { client, headers, member, useRead, useCursor, type People } from "./people.tsx"
import type { ProfileProps } from "./members.tsx"

const results = {
  blocked: "无法登录",
  undetermined: "暂不能确定",
  clear: "未发现阻碍",
}
const reasons: Record<string, string> = {
  organizationDisabled: "组织已停用",
  manualBlock: "成员已被手动停用",
  memberDeparted: "成员受离职限制",
  applicationDisabled: "应用已全局停用",
  organizationPolicy: "组织策略禁止登录",
  notAdmitted: "未满足成员准入规则",
  missingMapping: "缺少本组织的用户名映射",
  invalidMapping: "用户名映射无效",
  missingUsername: "未设置用户名",
  invalidUsername: "成员用户名无效",
  invalidResult: "映射后的用户名超出长度限制",
  mapped: "映射有效",
  revoked: "绑定已撤销",
  factorDisabled: "凭证已停用",
  missingPassword: "未设置密码",
  sourceDisabled: "身份源已停用或删除",
  sourceUnauthorized: "身份源未获授权",
  departed: "已确认离职或取消入职",
  acceptance: "等待接受邀请",
  activation: "等待激活",
  unverified: "缺少在职证据",
  expired: "在职确认已过期，需重新核验",
  employmentUnknown: "尚未从指定身份源确认在职状态",
  methodUnknown: "可选方式仍需核验在职状态",
  disallowed: "应用不允许此方式",
  noMethod: "没有可用的登录方式",
}
export const methods: Record<string, string> = {
  phone: "手机验证码",
  password: "密码",
  dingtalk: "钉钉",
  feishu: "飞书",
}
const checks = `${member}/sign-in-checks` as const
const grants = `${member}/grants` as const
type Filter = { q?: string; result?: keyof typeof results }
const names = (entries?: People["SignInEntry"][] | null) =>
  entries?.map((g) => g.displayName).join("、") || "无"
const reason = (key: string) => reasons[key] ?? key
function match(value: People["SignInMatch"]) {
  return [
    value.mode === "all" ? "全体成员" : value.mode === "selected" ? "指定成员" : value.mode,
    value.direct ? "直接选择" : "",
    value.groups?.length ? "成员组 " + names(value.groups) : "",
  ]
    .filter(Boolean)
    .join(" · ")
}

export function Diagnostics(props: ProfileProps) {
  const { workspace, organizationId, memberId } = props
  const [filter, apply] = useState<Filter>({})
  const [draft, edit] = useState<Filter>({})
  const [applicationId, select] = useState("")
  const cursor = useCursor()
  const { data, status, reload } = useRead(
    workspace,
    JSON.stringify([filter, cursor.after]),
    (signal) =>
      client.GET(checks, {
        params: {
          header: headers(workspace),
          path: { organizationId, memberId },
          query: { ...filter, after: cursor.after },
        },
        signal,
      })
  )
  return (
    <>
      <form
        className="people-tools"
        onSubmit={(e) => {
          e.preventDefault()
          select("")
          apply({ ...draft, q: draft.q?.trim() || undefined })
          cursor.reset()
          reload()
        }}
      >
        <label className="people-label grow">
          应用名称或 ID
          <Input
            allowClear
            value={draft.q ?? ""}
            onChange={(e) => edit({ ...draft, q: e.target.value })}
          />
        </label>
        <label className="people-label">
          诊断结果
          <Select
            allowClear
            placeholder="全部"
            value={draft.result}
            options={Object.entries(results).map(([value, label]) => ({ value, label }))}
            onChange={(result) => edit({ ...draft, result })}
          />
        </label>
        <Button htmlType="submit">查询应用</Button>
      </form>
      {status}
      {data?.items.length === 0 && <Empty description="暂无匹配的应用" />}
      {data?.items.map((r) => (
        <div key={r.application.id}>
          <div className="people-row">
            <div>
              <strong>{r.application.displayName}</strong>{" "}
              <Tag color={r.result === "blocked" ? "red" : "blue"}>{results[r.result]}</Tag>
              <code>{r.application.id}</code>
              {applicationId !== r.application.id &&
                [...(r.blockers ?? []), ...(r.uncertain ?? [])].map(reason).join("、")}
            </div>
            <Button
              onClick={() => select(applicationId === r.application.id ? "" : r.application.id)}
            >
              {applicationId === r.application.id ? "收起" : "查看准入与权限"}
            </Button>
          </div>
          {applicationId === r.application.id && (
            <Access {...props} applicationId={applicationId} />
          )}
        </div>
      ))}
      {data && cursor.controls(data.nextAfter)}
    </>
  )
}

export function Access({
  workspace,
  organizationId,
  memberId,
  applicationId,
}: ProfileProps & { applicationId: string }) {
  const resources = useCursor()
  const { data, status } = useRead(
    workspace,
    JSON.stringify([applicationId, resources.after]),
    (signal) =>
      client.GET(checks, {
        params: {
          header: headers(workspace),
          path: { organizationId, memberId },
          query: { applicationId, includeAccess: "true", resourceAfter: resources.after },
        },
        signal,
      })
  )
  const item = data?.items.find((i) => i.application.id === applicationId)
  if (!item) return status ?? <Empty description="应用已不可用" />
  return (
    <div className="people-section">
      <strong>
        {results[item.result]} · {new Date(item.checkedAt).toLocaleString()}
      </strong>
      <div>{[...(item.blockers ?? []), ...(item.uncertain ?? [])].map(reason).join("、")}</div>
      <p>
        {item.owner ? "所属组织" : "已接入"} · {item.application.protocol} · 成员准入{" "}
        {match(item.admission)}
      </p>
      {item.username && <p>用户名 {item.username}</p>}
      {item.methods?.map((m, i) => {
        const name = m.displayName || methods[m.method] || m.method
        return (
          <p key={i}>
            {m.authority ? `在职状态以${name}为准` : name} ·{" "}
            {m.reasons?.map(reason).join("、") || "未发现阻碍"}{" "}
            {m.confirmedAt && new Date(m.confirmedAt).toLocaleString()}
          </p>
        )
      })}
      {item.access && (
        <>
          <p>可见成员组　{names(item.access.visibleGroups)}</p>
          {item.access.resources.items?.map((r) => (
            <div key={r.id}>
              <strong>
                {r.displayName} · {r.id}
              </strong>
              {r.scopes?.map((s) => (
                <p key={s.scope}>
                  {s.scope} · {match(s)}
                </p>
              ))}
            </div>
          ))}
          {resources.controls(item.access.resources.nextAfter)}
        </>
      )}
    </div>
  )
}
const states = {
  active: "有效",
  expired: "已过期",
  revoked: "已撤销",
  ineligible: "不符合条件",
  unavailable: "暂不可用",
}
export function Grants(props: ProfileProps) {
  const { workspace, organizationId, memberId } = props
  const cursor = useCursor()
  const [grantId, select] = useState("")
  const { data, status } = useRead(workspace, cursor.after ?? "", (signal) =>
    client.GET(grants, {
      params: {
        header: headers(workspace),
        path: { organizationId, memberId },
        query: { after: cursor.after, limit: 20 },
      },
      signal,
    })
  )
  return (
    <>
      {status}
      {data?.items.length === 0 && <Empty description="暂无登录授权" />}
      {data?.items.map((g) => (
        <div key={g.id}>
          <div className="people-row">
            <div>
              <strong>{g.clientName}</strong> <Tag>{states[g.state]}</Tag>
              <code>{g.id}</code>
              <p>{g.scopes?.join(" ")}</p>
              <small>
                验证于 {new Date(g.authenticatedAt).toLocaleString()} · 到期于{" "}
                {new Date(g.expiresAt).toLocaleString()}
              </small>
            </div>
            <Button onClick={() => select(grantId === g.id ? "" : g.id)}>
              {grantId === g.id ? "收起" : "查看本次授权的原始 API 权限"}
            </Button>
          </div>
          {g.id === grantId && <GrantScopes {...props} grantId={grantId} />}
        </div>
      ))}
      {data && cursor.controls(data.nextAfter)}
    </>
  )
}

function GrantScopes({
  workspace,
  organizationId,
  memberId,
  grantId,
}: ProfileProps & { grantId: string }) {
  const { data, status } = useRead(workspace, grantId, (signal) =>
    client.GET(`${grants}/{grantId}/api-scopes`, {
      params: { header: headers(workspace), path: { organizationId, memberId, grantId } },
      signal,
    })
  )
  if (!data) return status
  if (data.status !== "checked") return <p>{states[data.status]}</p>
  if (!data.resources.length) return <Empty description="本次授权最初未包含 API 权限" />
  return data.resources.map((r) => (
    <div key={r.resourceId}>
      <strong>
        {r.displayName} · {r.resourceId}
      </strong>
      <p>原始授权　{r.original?.join("、") || "无"}</p>
      <p>原始权限中当前可用的 API 权限　{r.usable?.join("、") || "无"}</p>
      <p>需重新授权　{r.requiresNewAuthorization?.join("、") || "无"}</p>
      <p>不再符合条件　{r.ineligible?.join("、") || "无"}</p>
    </div>
  ))
}

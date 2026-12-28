import { Alert, Button, Checkbox, Empty, Input, Select, Tabs, Tag } from "antd"
import { useState } from "react"
import {
  client,
  headers,
  member,
  organization,
  useRead,
  useReview,
  type People,
} from "./people.tsx"
import type { ProfileProps } from "./members.tsx"
import { MemberGroups } from "./roster.tsx"
import { ManagementHistory } from "./history.tsx"
import { Diagnostics, Grants, methods } from "./member-diagnostics.tsx"

type Props = ProfileProps & { record: People["Member"]; reload: () => void }

export default function MemberAccess({ profile, ...props }: Props & { profile: React.ReactNode }) {
  return (
    <div className="people-section">
      <Tabs
        destroyOnHidden
        items={[
          { key: "profile", label: "基本信息", children: profile },
          { key: "binding", label: "凭据绑定", children: <Bindings {...props} /> },
          { key: "lifecycle", label: "在职管理", children: <Employment {...props} /> },
          { key: "diagnosis", label: "登录诊断", children: <Diagnostics {...props} /> },
          { key: "grant", label: "登录授权", children: <Grants {...props} /> },
          { key: "groups", label: "所属成员组", children: <MemberGroups {...props} /> },
          { key: "events", label: "成员记录", children: <ManagementHistory {...props} /> },
          { key: "receipt", label: "带回执的更新", children: <Receipts {...props} /> },
        ]}
      />
    </div>
  )
}

const bindings = `${member}/bindings` as const
const factor = "/bff/v1/factors/{factorId}"

function Bindings({ workspace, organizationId, memberId, record, reload }: Props) {
  const path = { organizationId, memberId }
  const header = headers(workspace)
  const { review, feedback } = useReview(workspace)
  const { data, status } = useRead(workspace, memberId, (signal) =>
    client.GET(bindings, { params: { header, path }, signal })
  )
  const [draft, edit] = useState("")
  const [factorId, inspect] = useState("")
  const [selected, select] = useState<People["Binding"]>()
  const [check, setCheck] = useState(0)
  const platform = workspace.session.actor.platform
  function revoke(item: People["Binding"]) {
    review({
      title: "撤销绑定",
      details: (
        <>
          <strong>
            {record.displayName} · {methods[item.factorType]}
          </strong>
          <p>{memberId}</p>
          <p>绑定 ID {item.id}</p>
          <Alert type="warning" title="使用该凭据的登录权限将失效。" />
        </>
      ),
      check: async (signal) =>
        (await client.GET(bindings, { params: { header, path }, signal })).data?.items.some(
          (b) =>
            b.id === item.id &&
            b.status === "active" &&
            b.authenticationFactorId === item.authenticationFactorId
        ) === true,
      send: (signal, c) =>
        client.DELETE(`${bindings}/{factorId}`, {
          params: {
            path: { ...path, factorId: item.authenticationFactorId },
            header: headers(workspace, c),
          },
          signal,
        }),
      done: reload,
      failed: reload,
    })
  }
  return (
    <>
      <div className="people-tools">
        <Button onClick={() => setCheck((n) => n + 1)}>检查成员资格</Button>
        {check > 0 && <Candidate key={check} workspace={workspace} {...path} />}
      </div>
      {status}
      {feedback}
      {data?.items.length === 0 && <Empty description="暂无绑定" />}
      {data?.items.map((b) => (
        <div key={b.id} className="people-row">
          <div>
            <strong>{methods[b.factorType]}</strong>{" "}
            <Tag>{b.status === "active" ? "有效" : "已撤销"}</Tag>
            <code>凭据 ID {b.authenticationFactorId}</code>
            <code>绑定 ID {b.id}</code>
            <small>{new Date(b.revokedAt ?? b.createdAt).toLocaleString()}</small>
            {selected?.id === b.id && (
              <Eligibility key={b.id} workspace={workspace} {...path} item={b} />
            )}
          </div>
          <div className="people-tools">
            <Button onClick={() => select(selected?.id === b.id ? undefined : b)}>
              {selected?.id === b.id ? "收起" : "检查凭据"}
            </Button>
            {platform && b.status === "active" && (
              <Button danger onClick={() => revoke(b)}>
                撤销绑定
              </Button>
            )}
          </div>
        </div>
      ))}
      {platform && (
        <>
          <form
            className="people-tools"
            onSubmit={(e) => {
              e.preventDefault()
              inspect(draft.trim())
            }}
          >
            <label className="people-label grow">
              凭据 ID
              <Input
                value={draft}
                onChange={(e) => {
                  edit(e.target.value)
                  inspect("")
                }}
              />
            </label>
            <Button htmlType="submit" disabled={!draft.trim()}>
              查询凭据
            </Button>
          </form>
          {factorId && (
            <Factor
              key={factorId}
              workspace={workspace}
              {...path}
              record={record}
              factorId={factorId}
              reload={reload}
            />
          )}
        </>
      )}
    </>
  )
}

function Candidate({ workspace, organizationId, memberId }: ProfileProps) {
  const { data, status } = useRead(workspace, memberId, (signal) =>
    client.POST(`${organization}/member-eligibility`, {
      params: { header: headers(workspace), path: { organizationId } },
      body: { memberIds: [memberId] },
      signal,
    })
  )
  return (
    <div role="status">
      {status}
      {data && (data.eligibleMemberIds.includes(memberId) ? "有可用凭据" : "没有可用凭据")}
    </div>
  )
}

function Eligibility({
  workspace,
  organizationId,
  memberId,
  item,
}: ProfileProps & { item: People["Binding"] }) {
  const { data, status } = useRead(workspace, item.id, (signal) =>
    client.POST("/bff/v1/eligibility", {
      params: { header: headers(workspace) },
      body: {
        organizationId,
        memberId,
        authenticationFactorId: item.authenticationFactorId,
        authenticationFactorType: item.factorType,
      },
      signal,
    })
  )
  return (
    <div role="status">
      {status}
      {data && (data.eligible && data.bindingId === item.id ? "该绑定可用" : "该绑定不可用")}
    </div>
  )
}

function Factor({
  workspace,
  organizationId,
  memberId,
  factorId,
  record,
  reload,
}: Props & { factorId: string }) {
  const params = { header: headers(workspace), path: { factorId } }
  const { data, status } = useRead(workspace, factorId, (signal) =>
    client.GET(factor, { params, signal })
  )
  const { review, feedback } = useReview(workspace)
  if (!data) return status
  const summary = (
    <p>
      {methods[data.type]} · {data.subject} · {data.status === "active" ? "有效" : "已停用"}
    </p>
  )
  return (
    <>
      {summary}
      {data.providerId && <p>身份源 ID {data.providerId}</p>}
      <Button
        disabled={data.status !== "active"}
        onClick={() =>
          review({
            title: "绑定凭据",
            details: (
              <>
                <strong>{record.displayName}</strong>
                <p>{memberId}</p>
                {summary}
                <p>{factorId}</p>
                <Alert type="warning" title="此凭据的持有人将能以该成员身份登录，请先核对归属。" />
              </>
            ),
            check: async (signal) =>
              (await client.GET(factor, { params, signal })).data?.updatedAt === data.updatedAt,
            send: (signal, c) =>
              client.POST(bindings, {
                params: { path: { organizationId, memberId }, header: headers(workspace, c) },
                signal,
                body: { authenticationFactorId: factorId },
              }),
            done: reload,
            failed: reload,
          })
        }
      >
        绑定凭据
      </Button>
      {feedback}
    </>
  )
}

const lifecycle = `${member}/lifecycle` as const

function Employment(props: Props) {
  const { workspace, organizationId, memberId } = props
  const { data, status } = useRead(workspace, memberId, (signal) =>
    client.GET(lifecycle, {
      params: { path: { organizationId, memberId }, header: headers(workspace) },
      signal,
    })
  )
  return data ? <Lifecycle {...props} state={data} /> : status
}

function Lifecycle({
  workspace,
  organizationId,
  memberId,
  record,
  state,
  reload,
}: Props & { state: People["MemberLifecycle"] }) {
  const { review, feedback } = useReview(workspace)
  const [authority, setAuthority] = useState(state.authority)
  const [correct, setCorrect] = useState(false)
  const [groupIds, groups] = useState<string[]>([])
  const [clientIds, apps] = useState<string[]>([])
  const [apiScopeReviews, scopes] = useState<string[]>([])
  const [preview, show] = useState<People["LifecycleReview"]>()
  const path = { organizationId, memberId }
  const sources = state.sources ?? []
  const current = sources.find((s) => s.bindingId === state.authority)
  const label = (id: string) =>
    id === "local"
      ? "MemberID 管理员"
      : (sources.find((s) => s.bindingId === id)?.displayName ?? "来源不可用")
  const self = workspace.session.actor.memberId === memberId
  const canChange = state.departed
    ? state.authority === "local" || current?.enabled
    : state.authority !== authority
  const change: People["LifecycleChange"] = state.departed
    ? correct
      ? { action: "correct", groupIds, clientIds, apiScopeReviews }
      : { action: "rehire" }
    : { action: "assign", authority }
  const summary = (
    <>
      <strong>
        {record.displayName} · {memberId}
      </strong>
      {state.departed ? (
        <>
          <p>
            {correct ? "纠正误判" : "重新入职"} · 恢复 {groupIds.length} 个组、{clientIds.length}{" "}
            个应用、{apiScopeReviews.length} 项 API 资格
          </p>
          {state.formerAdministrator && <Alert type="warning" title="原管理员角色不会恢复。" />}
          {state.manualBlock && <Alert type="warning" title="手动停用仍然生效。" />}
        </>
      ) : (
        <p>
          在职状态以谁为准　{label(state.authority)} → {label(authority)}
        </p>
      )}
    </>
  )
  const check = async (signal: AbortSignal) => {
    const next = (
      await client.GET(lifecycle, { params: { path, header: headers(workspace) }, signal })
    ).data
    return next?.revision === state.revision && next.departureId === state.departureId
  }
  function prepare() {
    review({
      title: "预览在职变更",
      details: summary,
      check,
      send: (signal, c) =>
        client.POST(`${lifecycle}/preview`, {
          params: { path, header: headers(workspace, c) },
          signal,
          body: change,
        }),
      done: show,
      failed: reload,
    })
  }
  const admission = preview?.admissionAfter?.map((a) => a.displayName).join("、") || "无"
  const restored = (
    <>
      {(state.groups ?? [])
        .filter((g) => groupIds.includes(g.id))
        .map((g) => (
          <p key={g.id}>
            成员组 · {g.displayName} · {g.id}
          </p>
        ))}
      {(state.applications ?? [])
        .filter((a) => clientIds.includes(a.id))
        .map((a) => (
          <p key={a.id}>
            应用 · {a.displayName} · {a.id}
          </p>
        ))}
      {state.apiScopes
        ?.filter((s) => apiScopeReviews.includes(s.review))
        .map((s) => (
          <p key={s.review}>
            {s.clientName} · {s.resourceUri} · {s.scope}
          </p>
        ))}
    </>
  )
  return (
    <div className="people-form">
      <div>
        创建来源　
        {state.creationSource === "local"
          ? "MemberID 自管"
          : state.creationSource === "unknown"
            ? "未知"
            : (sources.find((s) => s.providerId === state.creationProviderId)?.displayName ??
              state.creationProviderId)}
      </div>
      <div>
        {state.authority === "local"
          ? "在职状态由 MemberID 管理员确认"
          : current
            ? `在职状态以${current.displayName}为准`
            : "无法显示在职状态的确认来源"}{" "}
        {state.departed && <Tag color="red">离职限制</Tag>}
      </div>
      {sources.map((s) => (
        <div key={s.bindingId}>
          {s.displayName} ·{" "}
          {s.current
            ? "已确认在职"
            : s.departed
              ? "离职"
              : !s.enabled
                ? "已停用"
                : s.waiting || "待核验"}{" "}
          {s.confirmedAt && new Date(s.confirmedAt).toLocaleString()}
          <code className="people-muted"> {s.bindingId}</code>
        </div>
      ))}
      {!self && (
        <>
          {state.departed ? (
            <>
              <Alert
                type="warning"
                title="重新入职不会恢复原有权限。纠正误判时只恢复勾选项，成员组可能另行授予访问资格。"
              />
              <Checkbox
                disabled={!!preview}
                checked={correct}
                onChange={(e) => {
                  setCorrect(e.target.checked)
                  groups([])
                  apps([])
                  scopes([])
                }}
              >
                纠正误判，仅恢复勾选项
              </Checkbox>
              {correct && (
                <>
                  <div>
                    无法恢复　{state.skippedGroups} 个组、{state.skippedApplications} 个应用、
                    {state.skippedApiScopes ?? 0} 项 API 资格
                  </div>
                  {[
                    { name: "成员组", items: state.groups, selected: groupIds, update: groups },
                    {
                      name: "应用准入",
                      items: state.applications,
                      selected: clientIds,
                      update: apps,
                    },
                  ].map((section) => (
                    <div key={section.name}>
                      <strong>{section.name}</strong>
                      <Checkbox.Group
                        disabled={!!preview}
                        value={section.selected}
                        onChange={section.update}
                        options={(section.items ?? []).map((item) => ({
                          value: item.id,
                          label:
                            item.displayName +
                            " · " +
                            item.id +
                            (item.applications?.length
                              ? " · " + item.applications.map((a) => a.displayName).join("、")
                              : ""),
                        }))}
                      />
                    </div>
                  ))}
                  <div>直接授予的 API 申请资格</div>
                  <Checkbox.Group
                    disabled={!!preview}
                    value={apiScopeReviews}
                    onChange={scopes}
                    options={(state.apiScopes ?? []).map((item) => ({
                      value: item.review,
                      label: [
                        item.clientName,
                        item.displayName,
                        item.resourceUri,
                        item.scope,
                        item.description,
                      ].join(" · "),
                    }))}
                  />
                </>
              )}
            </>
          ) : (
            <label className="people-label">
              在职状态以谁为准
              <Select
                disabled={!!preview}
                value={authority}
                onChange={setAuthority}
                options={[
                  { value: "local", label: label("local") },
                  ...sources
                    .filter((s) => s.current || s.bindingId === state.authority)
                    .map((s) => ({
                      value: s.bindingId,
                      label: s.displayName,
                      disabled: !s.current,
                    })),
                ]}
              />
            </label>
          )}
          {preview ? (
            <>
              <p>变更后准入的应用　{admission}</p>
              <div className="people-tools">
                <Button onClick={() => show(undefined)}>重新选择</Button>
                <Button
                  type="primary"
                  onClick={() =>
                    review({
                      title: "变更在职状态",
                      details: (
                        <>
                          {summary}
                          {restored}
                          <p>变更后准入的应用　{admission}</p>
                        </>
                      ),
                      check,
                      send: (signal, c) =>
                        client.PUT(lifecycle, {
                          params: { path, header: headers(workspace, c) },
                          body: { ...change, confirmation: preview.confirmation },
                          signal,
                        }),
                      done: reload,
                      failed: reload,
                    })
                  }
                >
                  应用变更
                </Button>
              </div>
            </>
          ) : (
            <Button disabled={!canChange} onClick={prepare}>
              预览影响
            </Button>
          )}
          {feedback}
        </>
      )}
    </div>
  )
}

const receipt = `${member}/updates/{updateId}` as const
function Receipts({ workspace, memberId, organizationId, record }: Props) {
  const [id, edit] = useState("")
  const [target, select] = useState("")
  const [displayName, name] = useState("")
  const [manualBlocked, block] = useState<boolean>()
  const { review, feedback } = useReview(workspace)
  const path = { organizationId, memberId }
  const updateId = id.trim()
  const body = { displayName: displayName.trim() || undefined, manualBlocked }
  return (
    <div className="people-form">
      <label className="people-label">
        更新 ID
        <Input
          value={id}
          onChange={(e) => {
            edit(e.target.value)
            select("")
          }}
        />
      </label>
      <div className="people-tools">
        <Button
          onClick={() => {
            edit(crypto.randomUUID())
            select("")
          }}
        >
          生成新 ID
        </Button>
        <Button disabled={!updateId} onClick={() => select(updateId)}>
          查询回执
        </Button>
      </div>
      {target ? (
        <Receipt key={target} workspace={workspace} {...path} updateId={target} />
      ) : (
        <>
          <label className="people-label">
            新姓名
            <Input value={displayName} maxLength={128} onChange={(e) => name(e.target.value)} />
          </label>
          <label className="people-label">
            手动停用
            <Select
              allowClear
              value={manualBlocked === undefined ? undefined : manualBlocked ? "yes" : "no"}
              placeholder="不变"
              onChange={(v) => block(v === undefined ? undefined : v === "yes")}
              options={[
                { value: "yes", label: "停用" },
                { value: "no", label: "解除手动停用" },
              ]}
            />
          </label>
          <Button
            disabled={!updateId || (!body.displayName && manualBlocked === undefined)}
            onClick={() =>
              review({
                title: "提交带回执的更新",
                details: (
                  <>
                    <strong>
                      {record.displayName} · {memberId}
                    </strong>
                    <p>{updateId}</p>
                    <p>{body.displayName}</p>
                    {manualBlocked !== undefined && (
                      <Alert
                        type="warning"
                        title={
                          manualBlocked
                            ? "将停用成员并可能使现有登录失效。"
                            : "解除手动停用，离职限制仍然生效。"
                        }
                      />
                    )}
                    <p>请保存更新 ID。提交结果未知时，用此 ID 查询回执。</p>
                  </>
                ),
                check: async (signal) =>
                  (
                    await client.GET(member, {
                      params: { path, header: headers(workspace) },
                      signal,
                    })
                  ).data?.member.updatedAt === record.updatedAt,
                send: (signal, c) =>
                  client.PUT(receipt, {
                    params: { header: headers(workspace, c), path: { ...path, updateId } },
                    body,
                    signal,
                  }),
                done: () => select(updateId),
                failed: () => select(updateId),
              })
            }
          >
            提交更新
          </Button>
        </>
      )}
      {feedback}
    </div>
  )
}
function Receipt({
  workspace,
  memberId,
  organizationId,
  updateId,
}: ProfileProps & { updateId: string }) {
  const { data, status } = useRead(workspace, updateId, (signal) =>
    client.GET(receipt, {
      params: { header: headers(workspace), path: { memberId, organizationId, updateId } },
      signal,
    })
  )
  return (
    <>
      {status}
      {data && (
        <div>
          <strong>历史回执 · {new Date(data.createdAt).toLocaleString()}</strong>
          <p>
            {data.member.displayName} · {data.member.status === "active" ? "正常" : "已停用"}
          </p>
          <Alert type="info" title="请重新查询成员以查看当前状态。" />
        </div>
      )}
    </>
  )
}

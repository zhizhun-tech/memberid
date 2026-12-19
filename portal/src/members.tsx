import { Alert, Button, Checkbox, Empty, Input, Modal, Select, Tag } from "antd"
import { lazy, Suspense, useState } from "react"
import { AssignmentReview } from "./administrator.tsx"
import {
  client,
  headers,
  member,
  members,
  organization,
  useCursor,
  useRead,
  useReview,
  type People,
  type Scope,
} from "./people.tsx"
import type { MemberPath } from "./bff.ts"

const MemberAccess = lazy(() => import("./member-access.tsx"))
const Employees = lazy(() => import("./employees.tsx"))

type Filters = {
  q?: string
  status?: "active" | "blocked"
  administrator?: "yes" | "no"
  global?: boolean
}
type Row = People["Member"] & { administrator: boolean; organizationName?: string }

export default function Members({ workspace, organizationId }: Scope) {
  const [filters, setFilters] = useState<Filters>({})
  const [draft, setDraft] = useState<Filters>({})
  const [target, setTarget] = useState<MemberPath>()
  const [importing, showImport] = useState(false)
  const [name, setName] = useState("")
  const { review, feedback } = useReview(workspace)
  const cursor = useCursor()
  const { global, ...query } = filters
  const { data, status, reload } = useRead(
    workspace,
    JSON.stringify([organizationId, filters, cursor.after]),
    async (signal) => {
      const params = {
        header: headers(workspace),
        query: { ...query, after: cursor.after, limit: 20 },
      }
      if (global) {
        const { data, error } = await client.GET("/bff/v1/members", { params, signal })
        return { data: data && { items: data.items as Row[], nextAfter: data.nextAfter }, error }
      }
      const { data, error } = await client.GET(members, {
        params: { ...params, path: { organizationId } },
        signal,
      })
      return {
        data: data && {
          items: data.items.map((row): Row => ({
            ...row,
            administrator: data.administratorIds.includes(row.id),
          })),
          nextAfter: data.nextAfter,
        },
        error,
      }
    }
  )
  const platform = workspace.session.actor.platform
  const ordinary = !platform || organizationId !== workspace.session.actor.organizationId
  if (target)
    return (
      <MemberProfile
        key={target.memberId}
        workspace={workspace}
        {...target}
        back={() => {
          setTarget(undefined)
          reload()
        }}
      />
    )
  if (importing && ordinary)
    return (
      <Suspense fallback={<div role="status">正在加载通讯录</div>}>
        <Employees
          workspace={workspace}
          organizationId={organizationId}
          back={() => {
            showImport(false)
            reload()
          }}
        />
      </Suspense>
    )
  function create() {
    const displayName = name.trim()
    const path = { organizationId }
    review({
      title: "新建成员",
      details: (
        <>
          <strong>{displayName}</strong>
          <p>组织 ID {organizationId}</p>
        </>
      ),
      check: async (signal) =>
        (await client.GET(organization, { params: { path, header: headers(workspace) }, signal }))
          .data?.id === organizationId,
      send: (signal, c) =>
        client.POST(members, {
          params: { path, header: headers(workspace, c) },
          body: { displayName },
          signal,
        }),
      done: (data) => {
        setName("")
        setTarget({ organizationId, memberId: data.id })
      },
    })
  }
  return (
    <div className="people-section">
      <div className="people-title">
        <h2>{global ? "全部组织的成员" : "组织成员"}</h2>
        {!global && (
          <div className="people-tools">
            {ordinary && <Button onClick={() => showImport(true)}>从通讯录添加</Button>}
            <Input
              aria-label="新成员姓名"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="新成员姓名"
              maxLength={128}
              style={{ width: "12rem" }}
            />
            <Button type="primary" disabled={!name.trim()} onClick={create}>
              新建成员
            </Button>
          </div>
        )}
      </div>
      {feedback}
      <form
        className="people-tools"
        onSubmit={(e) => {
          e.preventDefault()
          cursor.reset()
          setFilters({ ...draft, q: draft.q?.trim() || undefined })
          reload()
        }}
      >
        <label className="people-label grow">
          姓名或成员 ID
          <Input
            value={draft.q ?? ""}
            allowClear
            onChange={(e) => setDraft({ ...draft, q: e.target.value })}
          />
        </label>
        <label className="people-label">
          成员状态
          <Select
            allowClear
            placeholder="全部"
            value={draft.status}
            onChange={(status) => setDraft({ ...draft, status })}
            options={[
              { value: "active", label: "正常" },
              { value: "blocked", label: "已停用" },
            ]}
          />
        </label>
        <label className="people-label">
          管理权限
          <Select
            allowClear
            placeholder="全部"
            value={draft.administrator}
            onChange={(administrator) => setDraft({ ...draft, administrator })}
            options={[
              { value: "yes", label: "管理员" },
              { value: "no", label: "普通成员" },
            ]}
          />
        </label>
        {platform && (
          <Checkbox
            checked={draft.global ?? false}
            onChange={(e) => setDraft({ ...draft, global: e.target.checked })}
          >
            跨组织
          </Checkbox>
        )}
        <Button htmlType="submit">查询</Button>
      </form>
      <div className="people-section">
        {status}
        {data?.items.length === 0 && <Empty description="暂无成员" />}
        {data?.items.map((row) => (
          <div key={row.id} className="people-row">
            <div>
              <strong>{row.displayName}</strong>{" "}
              {row.administrator && <Tag color="blue">管理员</Tag>}
              {row.status === "blocked" && <Tag color="red">{blockers(row)}</Tag>}
              <code>{row.id}</code>
              {row.organizationName && (
                <div className="people-muted">
                  {row.organizationName} · {row.organizationId}
                </div>
              )}
            </div>
            <Button
              onClick={() => setTarget({ memberId: row.id, organizationId: row.organizationId })}
            >
              查看详情
            </Button>
          </div>
        ))}
      </div>
      {data && cursor.controls(data.nextAfter)}
    </div>
  )
}

function blockers(row: People["Member"]) {
  return (
    row.blockSources.map((reason) => (reason === "manual" ? "手动停用" : "外部离职")).join("、") ||
    "已停用"
  )
}

export type ProfileProps = Scope & MemberPath

export function MemberProfile({
  workspace,
  organizationId,
  memberId,
  back,
  backLabel = "返回成员列表",
}: ProfileProps & { back: () => void; backLabel?: string }) {
  const path = { organizationId, memberId }
  const { data, status, reload } = useRead(workspace, memberId, (signal) =>
    client.GET(member, { params: { path, header: headers(workspace) }, signal })
  )
  const [secret, setSecret] = useState<People["GeneratedMemberPassword"]>()
  return (
    <div className="people-section">
      <div className="people-title">
        <Button onClick={back}>{backLabel}</Button>
        <Button onClick={reload}>重新查询</Button>
      </div>
      {status}
      {data && (
        <Profile
          workspace={workspace}
          {...path}
          data={data}
          reload={reload}
          password={(result) => {
            setSecret(result)
            reload()
          }}
        />
      )}
      {secret && (
        <Modal
          open
          title="新密码已生成"
          closable={false}
          keyboard={false}
          footer={
            <Button type="primary" onClick={() => setSecret(undefined)}>
              已保存，关闭
            </Button>
          }
        >
          <Alert showIcon type="warning" title="密码仅显示一次，请妥善保存。" />
          <p>登录用户名　{secret.username}</p>
          <code className="people-code">{secret.password}</code>
        </Modal>
      )}
    </div>
  )
}

function Profile({
  workspace,
  organizationId,
  memberId,
  data,
  reload,
  password,
}: ProfileProps & {
  data: People["MemberDetail"]
  reload: () => void
  password: (result: People["GeneratedMemberPassword"]) => void
}) {
  const path = { organizationId, memberId }
  const record = data.member
  const { actor } = workspace.session
  const system = actor.platform && actor.organizationId === organizationId
  const admin = data.administratorIds.includes(memberId)
  const [assignment, setAssignment] = useState(false)
  const [name, setName] = useState(record.displayName)
  const [address, setAddress] = useState(data.email.address)
  const [username, setUsername] = useState(data.loginUsername ?? "")
  const { review, feedback } = useReview(workspace)
  const manual = record.blockSources.includes("manual")
  const label = (
    <>
      <strong>{record.displayName}</strong>
      <p>成员 ID {memberId}</p>
      <p>组织 ID {organizationId}</p>
    </>
  )
  const check = async (signal: AbortSignal) => {
    const result = await client.GET(member, {
      params: { path, header: headers(workspace) },
      signal,
    })
    return (
      result.data?.member.id === memberId &&
      result.data.member.updatedAt === record.updatedAt &&
      result.data.loginUsername === data.loginUsername &&
      result.data.passwordUsername === data.passwordUsername
    )
  }
  function update(title: string, body: People["UpdateMember"]) {
    review({
      title,
      check,
      details: (
        <>
          {label}
          {body.displayName && <p>新姓名　{body.displayName}</p>}
          {body.manualBlocked && (
            <Alert type="warning" title="该成员将无法登录，现有登录授权可能失效。" />
          )}
          {body.manualBlocked === false && record.blockSources.includes("externalDeparture") && (
            <Alert type="warning" title="该成员仍受外部离职状态限制。" />
          )}
        </>
      ),
      send: (signal, c) =>
        client.PATCH(member, { params: { path, header: headers(workspace, c) }, body, signal }),
      done: reload,
    })
  }
  function issue() {
    const reset = !!data.passwordUsername
    review({
      title: reset ? "重置登录密码" : "设置登录密码",
      check,
      details: (
        <>
          {label}
          <p>登录用户名　{data.loginUsername || username.trim()}</p>
          {reset && <Alert type="warning" title="旧密码将立即失效，已有登录授权将被撤销。" />}
        </>
      ),
      send: (signal, c) => {
        const params = { path, header: headers(workspace, c) }
        return reset
          ? client.POST(`${member}/password/reset`, { params, body: {}, signal })
          : client.POST(`${member}/password`, {
              params,
              body: { username: data.loginUsername || username.trim() },
              signal,
            })
      },
      done: password,
    })
  }
  return (
    <>
      <div className="people-section">
        <div className="people-title">
          <h2>
            {record.displayName}{" "}
            <Tag color={record.status === "active" ? "green" : "red"}>
              {record.status === "active" ? "正常" : blockers(record)}
            </Tag>
          </h2>
          <div className="people-tools">
            <Tag color={admin ? "blue" : undefined}>
              {admin ? (system ? "平台管理员" : "组织管理员") : "普通成员"}
            </Tag>
            {actor.memberId !== memberId && (
              <Button danger={admin} onClick={() => setAssignment(true)}>
                {admin ? "撤销管理权限" : "授予管理权限"}
              </Button>
            )}
            <Button
              danger={!manual}
              onClick={() =>
                update(manual ? "解除手动停用" : "停用成员", { manualBlocked: !manual })
              }
            >
              {manual ? "解除手动停用" : "停用成员"}
            </Button>
          </div>
        </div>
        <div className="people-muted">
          <p>成员 ID　{memberId}</p>
          <p>组织 ID　{organizationId}</p>
        </div>
        {assignment && (
          <AssignmentReview
            workspace={workspace}
            target={{ ...path, displayName: record.displayName, enabled: admin }}
            close={(result) => {
              setAssignment(false)
              if (result !== "cancel") reload()
            }}
          />
        )}
        <div className="people-columns">
          <div className="people-form">
            <label className="people-label">
              姓名
              <Input value={name} maxLength={128} onChange={(e) => setName(e.target.value)} />
            </label>
            <div>
              <Button
                disabled={!name.trim() || name.trim() === record.displayName}
                onClick={() => update("修改姓名", { displayName: name.trim() })}
              >
                修改姓名
              </Button>
            </div>
          </div>
          <div className="people-form">
            <label className="people-label">
              邮箱
              <Input
                type="email"
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                allowClear
              />
            </label>
            <div className="people-tools">
              <Button
                disabled={address.trim() === data.email.address}
                onClick={() =>
                  review({
                    title: address.trim() ? "保存邮箱" : "清除邮箱",
                    details: (
                      <>
                        {label}
                        <p>
                          {data.email.address || "未设置"} → {address.trim() || "未设置"}
                        </p>
                      </>
                    ),
                    check: async (signal) =>
                      (
                        await client.GET(`${member}/email`, {
                          params: { path, header: headers(workspace) },
                          signal,
                        })
                      ).data?.revision === data.email.revision,
                    send: (signal, c) =>
                      client.PUT(`${member}/email`, {
                        params: { path, header: headers(workspace, c) },
                        body: { address: address.trim(), revision: data.email.revision },
                        signal,
                      }),
                    done: reload,
                  })
                }
              >
                {address.trim() ? "保存邮箱" : "清除邮箱"}
              </Button>
              {data.email.address && (
                <span className="people-muted">
                  {data.email.mailboxVerified ? "已验证" : "未验证"}
                </span>
              )}
            </div>
          </div>
        </div>
        <div className="people-form">
          <label className="people-label">
            登录用户名
            <Input
              readOnly={system && data.loginUsername === "root"}
              value={username}
              maxLength={64}
              onChange={(e) => setUsername(e.target.value)}
            />
          </label>
          <div className="people-tools">
            {!(system && data.loginUsername === "root") && (
              <Button
                disabled={!username.trim() || username.trim() === data.loginUsername}
                onClick={() =>
                  review({
                    title: "保存登录用户名",
                    check,
                    details: (
                      <>
                        {label}
                        <p>
                          {data.loginUsername || "未设置"} → {username.trim()}
                        </p>
                        {data.loginUsername && (
                          <Alert type="warning" title="旧用户名将立即释放，其他成员可以使用。" />
                        )}
                      </>
                    ),
                    send: (signal, c) =>
                      client.PUT(`${member}/login-name`, {
                        params: { path, header: headers(workspace, c) },
                        body: {
                          username: username.trim(),
                          expectedUsername: data.loginUsername ?? "",
                        },
                        signal,
                      }),
                    done: reload,
                  })
                }
              >
                保存登录用户名
              </Button>
            )}
            {actor.platform && (
              <Button
                danger={!!data.passwordUsername}
                disabled={
                  !username.trim() ||
                  (!!data.loginUsername && username.trim() !== data.loginUsername)
                }
                onClick={issue}
              >
                {data.passwordUsername ? "重置登录密码" : "设置登录密码"}
              </Button>
            )}
          </div>
        </div>
        {feedback}
      </div>
      <Suspense fallback={<div role="status">正在加载成员权限</div>}>
        <MemberAccess workspace={workspace} {...path} record={record} reload={reload} />
      </Suspense>
    </>
  )
}

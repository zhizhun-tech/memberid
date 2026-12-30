import {
  Alert,
  Badge,
  Button,
  Descriptions,
  Drawer,
  Dropdown,
  Flex,
  Form,
  Grid,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  Avatar,
} from "antd"
import {
  ContactsOutlined,
  MoreOutlined,
  PlusOutlined,
  ReloadOutlined,
  SearchOutlined,
} from "@ant-design/icons"
import { lazy, Suspense, useState } from "react"
import { AssignmentReview } from "./administrator.tsx"
import { DirectorySync } from "./directory-sync.tsx"
import { WorkProfile } from "./work-profile.tsx"
import { MemberFields, CustomValues } from "./member-fields.tsx"
import {
  client,
  RecordName,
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
}
type Row = People["Member"] & { administrator: boolean; organizationName?: string }

export default function Members({
  workspace,
  organizationId,
  global,
  admins,
}: Scope & { global: boolean; admins: boolean }) {
  const compact = !Grid.useBreakpoint().md
  const [filters, setFilters] = useState<Filters>({})
  const [creating, createDialog] = useState(false)
  const [candidates, choose] = useState(false)
  const [assignment, assign] = useState<Row>()
  const [target, setTarget] = useState<MemberPath>()
  const [sync, showSync] = useState(false)
  const [importing, showImport] = useState(false)
  const [name, setName] = useState("")
  const { review, feedback } = useReview(workspace)
  const cursor = useCursor()
  const query = admins
    ? { ...filters, administrator: candidates ? ("no" as const) : ("yes" as const) }
    : filters
  const { data, status, loading, reload } = useRead(
    workspace,
    JSON.stringify([organizationId, query, cursor.after]),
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
  const role = ordinary ? "组织管理员" : "平台管理员"
  function search(next: Filters) {
    cursor.reset()
    setFilters({ ...next, q: next.q?.trim() || undefined })
    reload()
  }
  function changeCandidates(next: boolean) {
    choose(next)
    search({})
  }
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
    if (!displayName) return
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
        createDialog(false)
        setTarget({ organizationId, memberId: data.id })
      },
    })
  }
  const show = (row: Row) => setTarget({ memberId: row.id, organizationId: row.organizationId })
  const title = admins ? (candidates ? "选择成员授予管理权限" : role) : global ? "成员管理" : "成员"
  return (
    <Flex vertical gap="middle">
      <Flex align="center" justify="space-between" gap="small" wrap>
        <Space>
          {candidates && <Button onClick={() => changeCandidates(false)}>返回</Button>}
          <Typography.Title level={4}>{title}</Typography.Title>
          {global && <Tag>全部组织</Tag>}
        </Space>
        {!global && (
          <Space wrap>
            {!admins && <MemberFields workspace={workspace} organizationId={organizationId} />}
            {!admins && ordinary && (
              <Button icon={<ContactsOutlined />} onClick={() => showImport(true)}>
                从通讯录添加
              </Button>
            )}
            {!admins && ordinary && (
              <Button onClick={() => showSync(true)}>同步问题</Button>
            )}
            {admins && !candidates && (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => changeCandidates(true)}>
                添加管理员
              </Button>
            )}
            {(!admins || candidates) && (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => createDialog(true)}>
                新建成员
              </Button>
            )}
          </Space>
        )}
      </Flex>
      {sync && !admins && !global && ordinary && (
        <Drawer title="同步问题" open size="large" onClose={() => showSync(false)}>
          <DirectorySync
            key={organizationId}
            workspace={workspace}
            organizationId={organizationId}
            changed={reload}
            open={(memberId) => {
              showSync(false)
              setTarget({ memberId, organizationId })
            }}
          />
        </Drawer>
      )}
      <Form<Filters>
        key={String(candidates)}
        layout="inline"
        initialValues={filters}
        onFinish={search}
        style={{ rowGap: 12 }}
      >
        <Form.Item name="q">
          <Input
            style={{ width: 210, maxWidth: "100%" }}
            prefix={<SearchOutlined />}
            placeholder="姓名或成员 ID"
            aria-label="姓名或成员 ID"
            allowClear
          />
        </Form.Item>
        <Form.Item name="status">
          <Select
            style={{ width: 120 }}
            aria-label="成员状态"
            placeholder="全部状态"
            allowClear
            options={[
              { value: "active", label: "正常" },
              { value: "blocked", label: "已停用" },
            ]}
          />
        </Form.Item>
        {!admins && (
          <Form.Item name="administrator">
            <Select
              style={{ width: 136 }}
              aria-label="管理权限"
              placeholder="全部角色"
              allowClear
              options={[
                { value: "yes", label: "管理员" },
                { value: "no", label: "普通成员" },
              ]}
            />
          </Form.Item>
        )}
        <Space>
          <Button type="primary" htmlType="submit">
            查询
          </Button>
          <Form.Item noStyle shouldUpdate>
            {(form) => (
              <Button
                onClick={() => {
                  form.setFieldsValue({ q: "", status: undefined, administrator: undefined })
                  search({})
                }}
              >
                重置
              </Button>
            )}
          </Form.Item>
        </Space>
      </Form>
      {!loading && status}
      <Table<Row>
        loading={loading}
        rowKey="id"
        dataSource={data?.items}
        pagination={false}
        locale={{ emptyText: admins && !candidates ? "未找到管理员" : "未找到成员" }}
        size="middle"
        scroll={compact ? undefined : { x: 620 }}
        columns={[
          {
            title: "姓名",
            key: "name",
            render: (_, row) => (
              <Flex gap="small" align="center">
                {!compact && <Avatar>{Array.from(row.displayName)[0]}</Avatar>}
                <RecordName record={row} open={() => show(row)} compact={compact}>
                  {compact && global && (
                    <Typography.Text type="secondary">
                      {row.organizationName || row.organizationId}
                    </Typography.Text>
                  )}
                  {compact && row.administrator && (
                    <Tag color="blue">
                      {platform && row.organizationId === workspace.session.actor.organizationId
                        ? "平台管理员"
                        : "组织管理员"}
                    </Tag>
                  )}
                </RecordName>
              </Flex>
            ),
          },
          {
            title: "所属组织",
            key: "organization",
            hidden: !global || compact,
            render: (_, row) => (
              <Typography.Text title={row.organizationId} copyable={{ text: row.organizationId }}>
                {row.organizationName || row.organizationId}
              </Typography.Text>
            ),
          },
          {
            title: "管理角色",
            key: "role",
            hidden: admins || compact,
            render: (_, row) =>
              row.administrator ? (
                <Tag color="blue">
                  {platform && row.organizationId === workspace.session.actor.organizationId
                    ? "平台管理员"
                    : "组织管理员"}
                </Tag>
              ) : (
                "普通成员"
              ),
          },
          {
            title: "状态",
            key: "status",
            render: (_, row) =>
              row.status === "active" ? (
                <Badge status="success" text="正常" />
              ) : (
                <Badge status="error" text={blockers(row)} />
              ),
          },
          {
            title: "加入时间",
            key: "created",
            responsive: ["lg"],
            render: (_, row) => new Date(row.createdAt).toLocaleDateString("zh-CN"),
          },
          {
            title: "操作",
            key: "actions",
            width: compact ? 78 : undefined,
            render: (_, row) => (
              <Space wrap>
                <Button type="link" size="small" onClick={() => show(row)}>
                  {compact ? "详情" : "查看详情"}
                </Button>
                {admins && row.id !== workspace.session.actor.memberId && (
                  <Button
                    type="link"
                    size="small"
                    danger={row.administrator}
                    onClick={() => assign(row)}
                  >
                    {row.administrator ? "撤销权限" : "授予权限"}
                  </Button>
                )}
              </Space>
            ),
          },
        ]}
      />
      {data && cursor.controls(data.nextAfter)}
      <Modal
        title="新建成员"
        open={creating}
        okText="下一步"
        okButtonProps={{ disabled: !name.trim() }}
        onCancel={() => {
          createDialog(false)
          setName("")
        }}
        onOk={create}
      >
        <Form layout="vertical" onFinish={create}>
          <Form.Item label="成员姓名" required htmlFor="create-member">
            <Input
              id="create-member"
              autoFocus
              maxLength={128}
              placeholder="请输入姓名"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Form.Item>
        </Form>
      </Modal>
      {feedback}
      <Drawer
        title="成员详情"
        size={840}
        open={!!target}
        destroyOnHidden
        onClose={() => {
          setTarget(undefined)
          reload()
        }}
      >
        {target && (
          <MemberProfile
            key={target.memberId}
            workspace={workspace}
            {...target}
            back={() => {
              setTarget(undefined)
              reload()
            }}
            embedded
          />
        )}
      </Drawer>
      {assignment && (
        <AssignmentReview
          workspace={workspace}
          target={{
            organizationId,
            memberId: assignment.id,
            displayName: assignment.displayName,
            enabled: assignment.administrator,
          }}
          close={(result) => {
            assign(undefined)
            if (result === "success") changeCandidates(false)
            else if (result === "reload") reload()
          }}
        />
      )}
    </Flex>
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
  embedded,
  backLabel = "返回成员列表",
}: ProfileProps & { back: () => void; backLabel?: string; embedded?: boolean }) {
  const path = { organizationId, memberId }
  const { data, status, reload } = useRead(workspace, memberId, (signal) =>
    client.GET(member, { params: { path, header: headers(workspace) }, signal })
  )
  const [secret, setSecret] = useState<People["GeneratedMemberPassword"]>()
  return (
    <div className={embedded ? undefined : "people-section"}>
      {!embedded && <Button onClick={back}>{backLabel}</Button>}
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
          <Descriptions
            column={1}
            size="small"
            items={[
              {
                key: "org",
                label: "组织 ID",
                children: <Typography.Text copyable>{organizationId}</Typography.Text>,
              },
              {
                key: "name",
                label: "登录账号",
                children: (
                  <Typography.Text copyable>
                    {secret.username + "@" + organizationId}
                  </Typography.Text>
                ),
              },
            ]}
          />
          <Typography.Text>密码　</Typography.Text>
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
  const [editing, edit] = useState(false)
  const [name, setName] = useState(record.displayName)
  const [address, setAddress] = useState(data.email.address)
  const managedEmail = data.email.source !== "administrator"
  const nameSync = data.displayNameSync
  const nameStatus = { pending: "待同步", synced: "已同步", unavailable: "未取得姓名", invalid: "姓名格式无效" }
  const emailStatus = { pending: "待同步", synced: "已同步", unavailable: "字段不可读", invalid: "邮箱格式无效" }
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
  function revokeSignIns() {
    review({
      title: "撤销全部登录",
      check,
      details: (
        <>
          {label}
          <Alert
            type="warning"
            title="该成员在所有设备上的登录和应用授权都将失效，包括离线访问。"
            description="成员可以重新登录。应用独立管理的会话和已签发的令牌可能继续有效，直到应用再次核验或令牌到期。"
          />
        </>
      ),
      send: (signal, c) =>
        client.POST(`${member}/sign-ins/revoke`, {
          params: { path, header: headers(workspace, c) },
          body: {},
          signal,
        }),
      done: () => {
        if (workspace.signal.aborted) return
        if (actor.memberId === memberId && actor.organizationId === organizationId) {
          void workspace.signOut()
        } else {
          reload()
        }
      },
    })
  }
  function issue() {
    if (!data.loginUsername && !username.trim()) return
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
  const profile = (
    <>
      {!editing ? (
        <Flex vertical gap="middle" align="start">
          <Descriptions
            bordered
            column={1}
            size="middle"
            style={{ width: "100%" }}
            items={[
              { key: "name", label: "姓名", children: record.displayName },
              {
                key: "nameSource",
                label: "姓名来源",
                children: nameSync
                  ? [nameSync.sourceField === "englishName" ? "英文名" : "通讯录姓名",
                     nameStatus[nameSync.status]].join(" · ")
                  : "本地管理",
              },
              {
                key: "login",
                label: "登录用户名",
                children: data.loginUsername || "未设置",
              },
              { key: "email", label: "邮箱", children: data.email.address || "未设置" },
              {
                key: "emailSource",
                label: "邮箱来源",
                children: managedEmail
                  ? [data.email.source === "feishu" ? "飞书" : "钉钉",
                     data.email.sourceField === "enterpriseEmail" ? "企业邮箱" : "通讯录邮箱",
                     data.email.syncStatus && emailStatus[data.email.syncStatus]].filter(Boolean).join(" · ")
                  : "本地管理",
              },
              {
                key: "password",
                label: "登录密码",
                children: data.passwordUsername ? "已设置" : "未设置",
              },
              {
                key: "created",
                label: "加入时间",
                children: new Date(record.createdAt).toLocaleString("zh-CN"),
              },
            ]}
          />
          <Space wrap>
            <Button
              type={actor.platform && !data.loginUsername ? "default" : "primary"}
              onClick={() => edit(true)}
            >
              编辑资料
            </Button>
            {actor.platform && data.loginUsername && (
              <Button onClick={issue}>
                {data.passwordUsername ? "重置登录密码" : "设置登录密码"}
              </Button>
            )}
            <Button danger onClick={revokeSignIns}>
              撤销全部登录
            </Button>
          </Space>
          {actor.platform && !data.loginUsername && (
            <Form layout="vertical" onFinish={issue}>
              <Form.Item required label="登录用户名" htmlFor="edit-member-login">
                <Input
                  id="edit-member-login"
                  value={username}
                  maxLength={64}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </Form.Item>
              <Button type="primary" htmlType="submit" disabled={!username.trim()}>
                设置登录密码
              </Button>
            </Form>
          )}
        </Flex>
      ) : (
        <>
          <Form layout="vertical" component={false}>
            <div className="people-columns">
              <div className="people-form">
                <Form.Item label="姓名" htmlFor="edit-member-name">
                  <Input
                    id="edit-member-name"
                    disabled={!!nameSync}
                    value={name}
                    maxLength={128}
                    onChange={(e) => setName(e.target.value)}
                  />
                </Form.Item>
                <div>
                  <Button
                    disabled={!!nameSync || !name.trim() || name.trim() === record.displayName}
                    onClick={() => update("修改姓名", { displayName: name.trim() })}
                  >
                    修改姓名
                  </Button>
                </div>
              </div>
              <div className="people-form">
                <Form.Item label="邮箱" htmlFor="edit-member-email">
                  <Input
                    id="edit-member-email"
                    disabled={managedEmail}
                    type="email"
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                    allowClear
                  />
                </Form.Item>
                <div className="people-tools">
                  <Button
                    disabled={managedEmail || address.trim() === data.email.address}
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
                            body: {
                              address: address.trim(),
                              revision: data.email.revision,
                            },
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
              <Form.Item label="登录用户名" htmlFor="edit-member-login">
                <Input
                  id="edit-member-login"
                  readOnly={system && data.loginUsername === "root"}
                  value={username}
                  maxLength={64}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </Form.Item>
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
                              <Alert
                                type="warning"
                                title="旧用户名将立即释放，其他成员可以使用。"
                              />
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
          </Form>
          <WorkProfile workspace={workspace} {...path} displayName={record.displayName} />
          <CustomValues
            key={path.memberId}
            workspace={workspace}
            {...path}
            displayName={record.displayName}
          />
          <Button
            type="link"
            onClick={() => {
              setName(record.displayName)
              setAddress(data.email.address)
              setUsername(data.loginUsername ?? "")
              edit(false)
            }}
          >
            返回资料
          </Button>
        </>
      )}
    </>
  )
  return (
    <>
      <div>
        <Flex gap="middle" vertical>
          <Flex wrap gap="small" justify="space-between" align="center">
            <Space wrap>
              <Typography.Title level={4} style={{ margin: 0 }}>
                {record.displayName}
              </Typography.Title>
              <Badge
                status={record.status === "active" ? "success" : "error"}
                text={record.status === "active" ? "正常" : blockers(record)}
              />
              <Tag color={admin ? "blue" : "default"}>
                {admin ? (system ? "平台管理员" : "组织管理员") : "普通成员"}
              </Tag>
            </Space>
            <Space>
              <Button icon={<ReloadOutlined />} aria-label="重新查询" onClick={reload} />
              {actor.memberId !== memberId && !admin && (
                <Button onClick={() => setAssignment(true)}>
                  {system ? "授予平台管理权限" : "授予管理权限"}
                </Button>
              )}
              <Dropdown
                trigger={["click"]}
                menu={{
                  items: [
                    ...(admin && actor.memberId !== memberId
                      ? [
                          {
                            key: "role",
                            label: system ? "撤销平台管理权限" : "撤销管理权限",
                            danger: true,
                          },
                        ]
                      : []),
                    { key: "block", label: manual ? "解除手动停用" : "停用成员", danger: !manual },
                  ],
                  onClick: ({ key }) =>
                    key === "role"
                      ? setAssignment(true)
                      : update(manual ? "解除手动停用" : "停用成员", { manualBlocked: !manual }),
                }}
              >
                <Button aria-label="更多成员操作" icon={<MoreOutlined />} />
              </Dropdown>
            </Space>
          </Flex>
          <Descriptions
            size="small"
            column={1}
            items={[
              {
                key: "id",
                label: "成员 ID",
                children: <Typography.Text copyable>{memberId}</Typography.Text>,
              },
              {
                key: "org",
                label: "组织 ID",
                children: <Typography.Text copyable>{organizationId}</Typography.Text>,
              },
            ]}
          />
        </Flex>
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
        <Suspense fallback={<div role="status">正在加载成员权限</div>}>
          <MemberAccess
            bindingDetails={data.bindings}
            authority={data.lifecycle.authority}
            workspace={workspace}
            {...path}
            record={record}
            reload={reload}
            profile={profile}
          />
          {feedback}
        </Suspense>
      </div>
    </>
  )
}

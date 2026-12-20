import { Alert, Button, Flex, Form, Grid, Input, Modal, Space, Table, Tabs, Typography } from "antd"
import { PlusOutlined, SearchOutlined } from "@ant-design/icons"
import { useState } from "react"
import {
  client,
  RecordName,
  headers,
  organization,
  useRead,
  useReview,
  useCursor,
  type Scope,
  type People,
} from "./people.tsx"
import { GroupMembers, groups, group } from "./roster.tsx"
import { ManagementHistory } from "./history.tsx"

export default function Groups(scope: Scope) {
  const { workspace, organizationId } = scope
  const compact = !Grid.useBreakpoint().md
  const [creating, createDialog] = useState(false)
  const [target, select] = useState("")
  const [displayName, name] = useState("")
  const [search, edit] = useState("")
  const [q, setQuery] = useState("")
  const cursor = useCursor()
  const { review, feedback } = useReview(workspace)
  const params = { header: headers(workspace), path: { organizationId } }
  const { data, status, reload, loading } = useRead(
    workspace,
    JSON.stringify([q, cursor.after]),
    (signal) =>
      client.GET(groups, {
        params: { ...params, query: { q: q || undefined, after: cursor.after } },
        signal,
      })
  )
  if (target)
    return (
      <Detail
        {...scope}
        groupId={target}
        back={() => {
          select("")
          reload()
        }}
      />
    )
  function create() {
    if (!displayName.trim()) return
    review({
      title: "新建成员组",
      details: (
        <>
          <strong>{displayName.trim()}</strong>
          <p>组织 ID {organizationId}</p>
        </>
      ),
      check: async (signal) =>
        (await client.GET(organization, { params, signal })).data?.id === organizationId,
      send: (signal, c) =>
        client.POST(groups, {
          params: { ...params, header: headers(workspace, c) },
          body: { displayName: displayName.trim() },
          signal,
        }),
      done: (item) => {
        createDialog(false)
        name("")
        select(item.id)
      },
      failed: reload,
    })
  }
  return (
    <Flex vertical gap="middle">
      <Flex wrap align="center" justify="space-between" gap="small">
        <Typography.Title level={4}>成员组</Typography.Title>
        <Button type="primary" icon={<PlusOutlined />} onClick={() => createDialog(true)}>
          新建成员组
        </Button>
      </Flex>
      <Form
        layout="inline"
        onFinish={() => {
          cursor.reset()
          setQuery(search.trim())
          reload()
        }}
      >
        <Space.Compact style={{ maxWidth: "100%" }}>
          <Input
            aria-label="组名或成员组 ID"
            placeholder="组名或成员组 ID"
            prefix={<SearchOutlined />}
            value={search}
            maxLength={128}
            allowClear
            onChange={(e) => edit(e.target.value)}
          />
          <Button type="primary" htmlType="submit">
            查询
          </Button>
        </Space.Compact>
      </Form>
      {!loading && status}
      <Table
        loading={loading}
        rowKey="id"
        dataSource={data?.items}
        size="middle"
        scroll={compact ? undefined : { x: 510 }}
        pagination={false}
        locale={{ emptyText: "暂无成员组" }}
        columns={[
          {
            title: "成员组",
            key: "group",
            render: (_, row) => (
              <RecordName record={row} compact={compact} open={() => select(row.id)} />
            ),
          },
          { title: "成员数", dataIndex: "memberCount", key: "size" },
          {
            title: "描述",
            responsive: ["md"],
            key: "description",
            render: (_, row) => row.description || "—",
          },
          {
            title: "操作",
            key: "actions",
            render: (_, row) => (
              <Button type="link" size="small" onClick={() => select(row.id)}>
                管理成员组
              </Button>
            ),
          },
        ]}
      />
      {data && cursor.controls(data.nextAfter)}
      <Modal
        title="新建成员组"
        open={creating}
        onCancel={() => {
          createDialog(false)
          name("")
        }}
        okText="下一步"
        okButtonProps={{ disabled: !displayName.trim() }}
        onOk={create}
      >
        <Form layout="vertical" onFinish={create}>
          <Form.Item required label="成员组名称" htmlFor="create-group">
            <Input
              id="create-group"
              value={displayName}
              maxLength={128}
              onChange={(e) => name(e.target.value)}
            />
          </Form.Item>
        </Form>
      </Modal>
      {feedback}
    </Flex>
  )
}

type Target = Scope & { groupId: string; back: () => void }
function Detail(props: Target) {
  const { workspace, organizationId, groupId, back } = props
  const { data, status, reload } = useRead(workspace, groupId, (signal) =>
    client.GET(group, {
      params: { path: { organizationId, groupId }, header: headers(workspace) },
      signal,
    })
  )
  return (
    <div className="people-section">
      <div className="people-title">
        <Button onClick={back}>返回成员组列表</Button>
        <Button onClick={reload}>重新查询</Button>
      </div>
      {status}
      {data && (
        <>
          <h2>
            {data.displayName} · {data.memberCount} 名成员
          </h2>
          <p className="people-muted">
            成员组 ID {groupId} · 版本 {data.revision}
          </p>
          <Tabs
            destroyOnHidden
            items={[
              {
                key: "members",
                label: "成员管理",
                children: <GroupMembers {...props} record={data} reload={reload} />,
              },
              {
                key: "settings",
                label: "组设置",
                children: <Settings {...props} data={data} reload={reload} />,
              },
              { key: "history", label: "成员组记录", children: <ManagementHistory {...props} /> },
            ]}
          />
        </>
      )}
    </div>
  )
}

function Settings({
  workspace,
  organizationId,
  groupId,
  data,
  back,
  reload,
}: Target & { data: People["GroupDetail"]; reload: () => void }) {
  const { review, feedback } = useReview(workspace)
  const [displayName, name] = useState(data.displayName)
  const [description, describe] = useState(data.description)
  const { revision, memberCount, applicationImpact } = data
  const path = { organizationId, groupId }
  const check = async (signal: AbortSignal) => {
    const next = (await client.GET(group, { params: { path, header: headers(workspace) }, signal }))
      .data
    return (
      next?.revision === revision &&
      next.memberCount === memberCount &&
      next.applicationImpact === applicationImpact
    )
  }
  const impact = (
    <>
      <h3>受影响的应用</h3>
      {!data.applications?.length && <p>无关联应用</p>}
      {data.applications?.map((app) => (
        <div key={app.id}>
          <strong>
            {app.displayName} · {app.protocol}
          </strong>{" "}
          <code>{app.id}</code>
          <p>
            {[app.admission && "成员准入", app.visibility && "成员组可见性"]
              .filter(Boolean)
              .join("、")}
          </p>
          {app.apiScopes?.map((s) => (
            <p key={s.resourceId + s.scope}>
              {s.displayName} · {s.resourceId} · {s.scope} · {s.losingMembers}{" "}
              人失去最后一条授权路径
            </p>
          ))}
        </div>
      ))}
    </>
  )
  return (
    <>
      <div className="people-form">
        <label className="people-label">
          成员组名称
          <Input value={displayName} onChange={(e) => name(e.target.value)} maxLength={128} />
        </label>
        <label className="people-label">
          组描述
          <Input value={description} onChange={(e) => describe(e.target.value)} maxLength={512} />
        </label>
        <div>
          <Button
            disabled={
              !displayName.trim() ||
              (data.displayName === displayName.trim() && description === data.description)
            }
            onClick={() =>
              review({
                title: "修改成员组",
                check,
                details: (
                  <>
                    <strong>
                      {data.displayName} → {displayName.trim()}
                    </strong>
                    <p>{groupId}</p>
                    <p>{description || "无描述"}</p>
                  </>
                ),
                send: (signal, c) =>
                  client.PUT(group, {
                    params: { path, header: headers(workspace, c) },
                    body: { displayName: displayName.trim(), description, revision },
                    signal,
                  }),
                done: reload,
                failed: reload,
              })
            }
          >
            保存组设置
          </Button>
        </div>
      </div>
      {feedback}
      {impact}
      <Button
        danger
        onClick={() =>
          review({
            title: "删除成员组",
            check,
            details: (
              <>
                <strong>
                  {data.displayName} · {memberCount} 名成员
                </strong>
                <p>{groupId}</p>
                {impact}
                <Alert
                  type="warning"
                  title="成员关系和关联策略中的引用将被清除，同名新组不会继承这些权限。"
                />
              </>
            ),
            send: (signal, c) =>
              client.DELETE(group, {
                params: { path, header: headers(workspace, c) },
                body: { revision, memberCount, applicationImpact },
                signal,
              }),
            done: back,
            failed: reload,
          })
        }
      >
        删除成员组
      </Button>
    </>
  )
}

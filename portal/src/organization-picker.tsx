import { BankOutlined, PlusOutlined, ReloadOutlined, SearchOutlined } from "@ant-design/icons"
import {
  Alert,
  Badge,
  Button,
  Drawer,
  Flex,
  Form,
  Grid,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
} from "antd"
import { useState } from "react"
import {
  client,
  RecordName,
  headers,
  organizations,
  useCursor,
  useRead,
  type People,
  type Scope,
} from "./people.tsx"
import Organizations, { NewOrganization } from "./organizations.tsx"
import { pages, type enrollment } from "./navigation.ts"

type Org = People["Organization"]
type Filters = { q?: string; status?: Org["status"] }
type Props = Scope & {
  select: (id: string) => void
  configure: (id: string) => void
  admins: (id: string) => void
  invite?: ReturnType<typeof enrollment>
  destination?: "groups" | "providers"
}

export default function OrganizationPicker({
  workspace,
  organizationId,
  select,
  configure,
  invite,
  admins,
  destination,
}: Props) {
  const compact = !Grid.useBreakpoint().md
  const [detail, inspect] = useState<Org>()
  const [creating, create] = useState(false)
  const [filter, apply] = useState<Filters>({})
  const cursor = useCursor()
  const q = filter.q?.trim().toLowerCase()
  const filtering = !!(q || filter.status)
  const { data, status, loading, reload } = useRead(
    workspace,
    JSON.stringify([filter, cursor.after]),
    async (signal) => {
      // The BFF exposes a cursor only. Scan beyond the first page for explicit searches.
      const items: Org[] = []
      let after = cursor.after
      do {
        const result = await client.GET(organizations, {
          params: { header: headers(workspace), query: { after, limit: filtering ? 100 : 20 } },
          signal,
        })
        if (!result.data) return { error: result.error }
        for (const org of result.data.items) {
          if (filter.status && filter.status !== org.status) continue
          if (q && !org.displayName.toLowerCase().includes(q) && !org.id.includes(q)) continue
          items.push(org)
        }
        after = result.data.nextAfter
      } while (filtering && after)
      return { data: { items, nextAfter: after } }
    }
  )
  function search(next: Filters) {
    cursor.reset()
    apply(next)
    reload()
  }
  return (
    <Flex vertical gap="middle">
      <Flex justify="space-between" align="center" gap="small" wrap>
        <Typography.Title level={4}>
          {invite ? "选择接入组织" : destination ? "选择管理组织" : "组织管理"}
        </Typography.Title>
        <Space>
          <Tooltip title="刷新">
            <Button aria-label="刷新组织" icon={<ReloadOutlined />} onClick={reload} />
          </Tooltip>
          {!invite && !destination && (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => create(true)}>
              新建组织
            </Button>
          )}
        </Space>
      </Flex>
      {destination && (
        <Alert
          showIcon
          type="info"
          title={"请选择要管理的组织，然后进入“" + pages[destination][0] + "”。"}
        />
      )}
      {invite && (
        <Alert
          showIcon
          type="info"
          title={"选择使用该 " + invite.protocol.toUpperCase() + " 应用的组织，再核对接入信息。"}
        />
      )}
      <Form layout="inline" onFinish={search} onReset={() => search({})} style={{ rowGap: 12 }}>
        <Form.Item name="q">
          <Input
            aria-label="组织名称或 ID"
            placeholder="组织名称或 ID"
            allowClear
            prefix={<SearchOutlined />}
          />
        </Form.Item>
        <Form.Item name="status">
          <Select
            aria-label="组织状态"
            allowClear
            placeholder="全部状态"
            style={{ width: 132 }}
            options={[
              { value: "enabled", label: "已启用" },
              { value: "disabled", label: "已停用" },
            ]}
          />
        </Form.Item>
        <Space>
          <Button type="primary" htmlType="submit">
            查询
          </Button>
          <Button htmlType="reset">重置</Button>
        </Space>
      </Form>
      {!loading && status}
      <Table<Org>
        size="middle"
        rowKey="id"
        loading={loading}
        dataSource={data?.items}
        locale={{ emptyText: filtering ? "没有符合条件的组织" : "暂无组织" }}
        pagination={
          filtering ? { hideOnSinglePage: true, pageSize: 20, showSizeChanger: false } : false
        }
        scroll={compact ? undefined : { x: 640 }}
        columns={[
          {
            title: "组织名称",
            dataIndex: "displayName",
            key: "name",
            width: compact ? undefined : "32%",
            render: (_, row) => (
              <Flex gap="small" align="center">
                {!compact && <BankOutlined />}
                <RecordName record={row} open={() => inspect(row)} compact={compact}>
                  {compact && row.id === organizationId && <Tag color="blue">系统组织</Tag>}
                </RecordName>
              </Flex>
            ),
          },
          {
            title: "类型",
            key: "kind",
            responsive: ["md"],
            render: (_, row) =>
              row.id === organizationId ? <Tag color="blue">系统组织</Tag> : "普通组织",
          },
          {
            title: "状态",
            key: "status",
            render: (_, row) =>
              row.status === "enabled" ? (
                <Badge status="success" text="已启用" />
              ) : (
                <Badge status="default" text="已停用" />
              ),
          },
          {
            title: "可用管理员",
            key: "administrators",
            responsive: ["md"],
            render: (_, row) =>
              !row.administratorStatus ? (
                "—"
              ) : row.administratorStatus.available ? (
                row.administratorStatus.available + " 人"
              ) : (
                <Tag color="warning">暂无管理员</Tag>
              ),
          },
          {
            title: "创建时间",
            key: "created",
            responsive: ["xl"],
            render: (_, row) => new Date(row.createdAt).toLocaleDateString("zh-CN"),
          },
          {
            title: "操作",
            key: "actions",
            width: compact ? 92 : 160,
            render: (_, row) => (
              <Space wrap>
                <Button type="link" size="small" onClick={() => select(row.id)}>
                  {invite || destination ? "选择组织" : "进入管理"}
                </Button>
                {!compact && (
                  <Button type="link" size="small" onClick={() => inspect(row)}>
                    详情
                  </Button>
                )}
              </Space>
            ),
          },
        ]}
      />
      {data && !filtering && cursor.controls(data.nextAfter)}
      <Drawer
        open={!!detail}
        onClose={() => inspect(undefined)}
        size={560}
        title="组织详情"
        extra={
          detail && (
            <Button type="primary" onClick={() => select(detail.id)}>
              {invite || destination ? "选择组织" : "进入管理"}
            </Button>
          )
        }
      >
        {detail && (
          <Organizations
            key={detail.id}
            workspace={workspace}
            organizationId={detail.id}
            changed={reload}
            openAdmins={() => admins(detail.id)}
          />
        )}
      </Drawer>
      <Modal
        open={creating}
        onCancel={() => create(false)}
        destroyOnHidden
        title="新建组织"
        footer={null}
      >
        <NewOrganization workspace={workspace} organizationId={organizationId} select={configure} />
      </Modal>
    </Flex>
  )
}

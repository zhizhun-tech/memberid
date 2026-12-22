import { Alert, Button, Flex, Input, Table, Tag, Typography } from "antd"
import { useState } from "react"
import { type Scope, useQuery, useReview } from "./tasks.tsx"
import { client, type Models, read, write } from "./transport.ts"

type Domain = Models["OrganizationDomain"]
type Result = Models["DomainResult"]
type Operation = Models["DomainOperation"]["operation"]
const collection = "/bff/v1/organizations/{organizationId}/domains"
const labels = { verify: "检查 DNS 记录", discard: "放弃验证", remove: "处理域名移除请求" }
const messages: Record<Result["outcome"], string> = {
  verified: "域名已验证",
  removed: "已移除",
  missing: "未找到匹配的 TXT 记录。请核对记录，等待 DNS 生效后重试。",
  unavailable: "DNS 查询暂时不可用，请稍后重试。",
  expired: "验证记录已过期。请放弃本次验证并重新添加域名。",
  conflict: "域名与现有验证或绑定冲突，请联系管理员。",
  inUse: "未移除域名。请先解除以下绑定。",
}

export function Domains({ workspace, organizationId }: Scope) {
  const [name, setName] = useState("")
  const [result, setResult] = useState<{ name: string; value: Result }>()
  const load = read((signal, header) =>
    client.GET(collection, { signal, params: { header, path: { organizationId } } })
  )
  const { data, status, reload } = useQuery(workspace, organizationId, load)
  const { review, feedback } = useReview(workspace)

  function add() {
    const input = name.trim()
    setResult(undefined)
    review(
      "添加域名",
      input,
      write((signal, header) =>
        client.POST(collection, {
          signal,
          params: { header, path: { organizationId } },
          body: { name: input },
        })
      ),
      load,
      () => true,
      () => {
        setName("")
        reload()
      }
    )
  }

  function change(domain: Domain, operation: Operation) {
    setResult(undefined)
    review(
      labels[operation],
      operation === "remove" ? `移除 ${domain.name} 后，其他组织可重新验证该域名。` : domain.name,
      write((signal, header) =>
        client.POST(`${collection}/{domainId}`, {
          signal,
          params: { header, path: { organizationId, domainId: domain.id } },
          body: { operation },
        })
      ),
      load,
      (fresh) => fresh.items.some((d) => d.id === domain.id && d.verified === domain.verified),
      (value) => {
        setResult({ name: domain.name, value })
        reload()
      },
      reload
    )
  }

  return (
    <Flex vertical gap="middle">
      <Typography.Title level={4}>域名验证</Typography.Title>
      <form onSubmit={(event) => { event.preventDefault(); add() }}>
        <Flex gap="small" wrap>
          <Input
            aria-label="域名"
            placeholder="example.com"
            value={name}
            required
            onChange={(e) => setName(e.target.value)}
          />
          <Button type="primary" htmlType="submit" disabled={!name.trim()}>添加域名</Button>
          <Button onClick={reload}>刷新</Button>
        </Flex>
      </form>
      {feedback}
      {result && (
        <Alert
          showIcon
          type={["verified", "removed"].includes(result.value.outcome) ? "success" : "warning"}
          title={result.name + " · " + messages[result.value.outcome]}
          description={result.value.references?.map((uri) => <div key={uri}>{uri}</div>)}
        />
      )}
      {status}
      {data && (
        <Table<Domain>
          rowKey="id"
          dataSource={data.items}
          pagination={{ hideOnSinglePage: true }}
          scroll={{ x: 760 }}
          locale={{ emptyText: "尚未添加域名" }}
          columns={[
            { title: "域名", dataIndex: "name" },
            {
              title: "验证状态",
              render: (_, d) => d.verified ? <Tag color="success">已验证</Tag> : <Tag>待验证</Tag>,
            },
            {
              title: "DNS TXT 记录",
              render: (_, d) => d.verified ? "—" : (
                <Flex vertical gap="small">
                  <div>名称 <Typography.Text copyable code>{d.txtName}</Typography.Text></div>
                  <div>值 <Typography.Text copyable code>{d.txtValue}</Typography.Text></div>
                  {d.expiresAt && <span>有效期至 {new Date(d.expiresAt).toLocaleString()}</span>}
                </Flex>
              ),
            },
            {
              title: "操作",
              render: (_, d) => d.verified ? (
                <Button danger onClick={() => change(d, "remove")}>移除</Button>
              ) : (
                <Flex gap="small">
                  <Button onClick={() => change(d, "verify")}>验证</Button>
                  <Button onClick={() => change(d, "discard")}>放弃验证</Button>
                </Flex>
              ),
            },
          ]}
        />
      )}
    </Flex>
  )
}

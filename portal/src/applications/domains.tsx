import { Alert, Button, Drawer, Flex, Input, Select, Table, Tag, Typography } from "antd"
import { linkTo } from "../navigation.ts"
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

export function PublisherDomain({
  workspace, organizationId, applicationId, protocol,
}: Scope & { applicationId: string; protocol: "oidc" | "saml" }) {
  const endpoint = protocol === "oidc"
    ? "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/publisher-domain"
    : "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/publisher-domain"
  const path = { organizationId, applicationId }
  const load = read((signal, header) => client.GET(endpoint, { signal, params: { header, path } }))
  const { data, status, reload } = useQuery(workspace, applicationId, load)
  const { review, feedback } = useReview(workspace)
  const [editing, edit] = useState(false)
  function save(domain?: Domain) {
    if (!data) return
    const body: Models["PublisherDomainChange"] = {
      expectedDomainId: data.domainId,
      operation: domain ? "set" : "clear",
      domainId: domain?.id,
    }
    review(
      domain ? "设置发布者域名" : "清除发布者域名",
      <>{applicationId} · {data.name || "未设置"} → {domain?.name || "未设置"}</>,
      write((signal, header) => client.PUT(endpoint, { signal, params: { header, path }, body })),
      load,
      (fresh) => fresh.domainId === data.domainId,
      () => { edit(false); reload() },
      reload
    )
  }
  return (
    <Flex vertical gap="small">
      {status}
      {feedback}
      {data && (
        <Flex align="center" gap="small" wrap>
          <span>发布者域名 · {data.name || (data.domainId ? "已暂停展示" : "未设置")}</span>
          <Button size="small" onClick={() => edit(!editing)}>{editing ? "取消" : "设置"}</Button>
          {data.domainId && <Button size="small" onClick={() => save()}>清除</Button>}
        </Flex>
      )}
      {editing && data && (
        <DomainPicker workspace={workspace} organizationId={organizationId} current={data.domainId} save={save} />
      )}
    </Flex>
  )
}

function DomainPicker({ workspace, organizationId, current, save }: Scope & {
  current: string; save: (domain: Domain) => void
}) {
  const load = read((signal, header) =>
    client.GET(collection, { signal, params: { header, path: { organizationId } } })
  )
  const { data, status, reload } = useQuery(workspace, organizationId, load)
  const [id, select] = useState<string>()
  const options = data?.items.filter((d) => d.verified && !d.suspended) ?? []
  const selected = options.find((d) => d.id === id)
  return (
    <Flex gap="small" wrap align="center">
      {status}
      <Select
        aria-label="发布者域名"
        placeholder="选择已验证的域名"
        options={options.map((d) => ({ label: d.name, value: d.id }))}
        value={selected?.id}
        onChange={select}
      />
      <Button disabled={!selected || selected.id === current} onClick={() => selected && save(selected)}>保存</Button>
      <Button onClick={reload}>刷新</Button>
      <Typography.Link href={linkTo("domains", organizationId)} target="_blank" rel="noopener">验证组织域名</Typography.Link>
    </Flex>
  )
}

export function Domains({ workspace, organizationId }: Scope) {
  const [dispute, setDispute] = useState<string>()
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
              render: (_, d) => d.suspended ? <Tag color="warning">已暂停</Tag> :
                d.verified ? <Tag color="success">已验证</Tag> : <Tag>待验证</Tag>,
            },
            {
              title: "DNS TXT 记录",
              render: (_, d) => !d.txtValue ? "—" : (
                <Flex vertical gap="small">
                  {d.verified && <Tag>复核记录</Tag>}
                  <div>名称 <Typography.Text copyable code>{d.txtName}</Typography.Text></div>
                  <div>值 <Typography.Text copyable code>{d.txtValue}</Typography.Text></div>
                  {d.expiresAt && <span>有效期至 {new Date(d.expiresAt).toLocaleString()}</span>}
                </Flex>
              ),
            },
            {
              title: "操作",
              render: (_, d) => d.verified ? (
                <Flex gap="small">
                  {workspace.session.actor.platform && <Button onClick={() => setDispute(d.id)}>争议复核</Button>}
                  {!d.suspended && <Button danger onClick={() => change(d, "remove")}>移除</Button>}
                </Flex>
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
      {dispute && <DomainReview workspace={workspace} organizationId={organizationId}
        domainId={dispute} close={() => setDispute(undefined)} changed={reload} />}
    </Flex>
  )
}

const reviewPath = `${collection}/{domainId}/review` as const
const actions = {
  challenge: "要求重新提供 DNS 证明",
  check: "核对 TXT 记录",
  suspend: "暂停使用",
  dismiss: "结束复核并保留域名",
  release: "确认失去控制权并释放域名",
}
const outcomes: Record<string, string> = {
  pending: "等待核对", verified: "记录匹配", missing: "未找到匹配记录",
  unavailable: "DNS 查询暂时不可用", expired: "记录已过期",
}

function DomainReview({ workspace, organizationId, domainId, close, changed }: Scope & {
  domainId: string
  close: () => void
  changed: () => void
}) {
  const path = { organizationId, domainId }
  const load = read((signal, header) => client.GET(reviewPath, { signal, params: { header, path } }))
  const { data, status, reload } = useQuery(workspace, domainId, load)
  const { review, feedback } = useReview(workspace)
  const [reason, setReason] = useState("")
  const references = data?.references.map((ref) => <Typography.Text key={ref}>{ref}</Typography.Text>)
  function decide(operation: keyof typeof actions) {
    if (!data) return
    review(
      actions[operation],
      <Flex vertical gap="small">
        <strong>{data.name}</strong>
        {operation === "release" && <Alert showIcon type="error"
          title="永久解绑以下 URI 并清除发布者域名。其他组织须重新验证，应用和授权仍归原组织。"/>}
        {operation === "suspend" && <Alert showIcon type="warning"
          title="暂停使用相关 URI 和展示发布者域名，保留绑定。"/>}
        {references}
        <div>{reason}</div>
      </Flex>,
      write((signal, header) => client.POST(reviewPath, {
        signal, params: { header, path }, body: { operation, review: data.review, reason },
      })),
      load,
      (fresh) => fresh.review === data.review,
      (result) => {
        changed()
        if (result.released || operation === "dismiss") close()
        else reload()
      },
      reload
    )
  }
  return (
    <Drawer open title="域名争议复核" onClose={close}>
      {status}
      {data && (
        <Flex vertical gap="middle">
          <div>{data.name} · {data.suspended ? "已暂停" : "使用中"}</div>
          <div>DNS 证明 · {outcomes[data.evidence] || "未要求复核"}</div>
          <strong>受影响的绑定（{data.references.length}）</strong>
          {references}
          <Input.TextArea aria-label="处理依据" placeholder="处理依据（请勿填写验证值）"
            value={reason} maxLength={512} onChange={(e) => setReason(e.target.value)} />
          <Flex wrap gap="small">
            {(Object.keys(actions) as (keyof typeof actions)[]).map((action) => (
              <Button key={action} danger={action === "release"}
                disabled={!reason.trim() || (action === "check" && !data.evidence) ||
                  (action === "suspend" && data.suspended)}
                onClick={() => decide(action)}>{actions[action]}</Button>
            ))}
          </Flex>
          {feedback}
        </Flex>
      )}
    </Drawer>
  )
}

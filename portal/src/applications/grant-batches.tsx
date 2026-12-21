import { Alert, Button, Flex, Input, Select, Table, Tag } from "antd"
import { useState } from "react"
import { authorities, Impact } from "./service-grants.tsx"
import { approveBatch, batchReceipt, previewBatch } from "./service-api.ts"
import { reviewsStillCurrent, selectedGrantReviews } from "./service-values.ts"
import { Identifier, useQuery, useReview, uuid, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"

type InputList = Models["ServiceGrantBatchInput"]
type Result = Models["ServiceGrantBatchResult"]
type Row = Models["ServiceGrantBatchRow"]
type Request = { resource: string; input: InputList }

const statuses = {
  ready: "可审批", individual: "需单独审批", unavailable: "不可审批", unchanged: "已具备权限",
  approved: "已批准", changed: "已变化，需重新核对", excluded: "未选择",
}

function Summary({ result }: { result: Result }) {
  const grant = result.rows.find((row) => row.grant)?.grant
  return (
    <div className="app-preview">
      <strong>{authorities[result.authority]}</strong>
      <Identifier name="操作组织" id={result.organizationId} />
      <Identifier name="使用组织" id={result.consumerId} />
      <Identifier name={grant ? grant.resourceName + " · " + grant.resourceUri : "API 资源"} id={result.resourceId} />
      {result.scopes.map((scope) => {
        const description = grant?.available.find((s) => s.name === scope)?.description
        return <span key={scope}>{scope}{description && " · " + description}</span>
      })}
    </div>
  )
}

function Entries({ result, selected, select }: {
  result: Result
  selected?: string[]
  select?: (ids: string[]) => void
}) {
  const receipt = !!result.batchId
  return (
    <Table<Row> rowKey="clientId" size="small" dataSource={result.rows}
      pagination={{ pageSize: 10, showSizeChanger: false, hideOnSinglePage: true }}
      scroll={{ x: receipt ? 420 : 620 }}
      rowSelection={select && {
        selectedRowKeys: selected,
        onChange: (keys) => select(keys.map(String)),
        getCheckboxProps: (row) => ({ disabled: !row.review, "aria-label": "选择客户端 " + row.clientId }),
      }}
      expandable={receipt ? undefined : {
        rowExpandable: (row) => !!row.grant,
        expandedRowRender: (row) => row.grant && <Impact item={row.grant} />,
      }}
      columns={[
        { title: "直属客户端", key: "client", render: (_, row) =>
          <>
            <Identifier name={row.grant?.displayName ?? ""} id={row.clientId} />
            {row.grant?.recipientKind === "serviceAccount" &&
              <Identifier name="服务账号" id={row.grant.recipientId} />}
          </> },
        { title: "当前权限 → 审批后", key: "change", hidden: receipt, render: (_, row) => {
          const previous = row.grant?.decisions.find((d) => d.authority === result.authority)
          return previous ? <>{previous.scopes.join("、") || "无"} → {row.proposed?.join("、") || "不变"}</> : "—"
        } },
        { title: "状态", key: "status", render: (_, row) =>
          <Tag color={row.status === "approved" ? "success" : row.status === "changed" ? "warning" : undefined}>
            {statuses[row.status]}
          </Tag> },
      ]} />
  )
}

function Receipt({ workspace, organizationId, resource, id }: Scope & { resource: string; id: string }) {
  const { data, status } = useQuery(workspace, resource + id, batchReceipt(organizationId, resource, id))
  if (!data) return status
  return (
    <>
      <Summary result={data} />
      <strong>已批准 {data.rows.filter((row) => row.status === "approved").length} / {data.rows.length}</strong>
      <Entries result={data} />
    </>
  )
}

function ReviewList({ workspace, organizationId: org, request, lookup }: Scope & {
  request: Request
  lookup: (id: string) => void
}) {
  const { input, resource } = request
  const load = previewBatch(org, resource, input)
  const { data, status } = useQuery(workspace, JSON.stringify(request), load)
  const [selected, select] = useState<string[]>([])
  const { review, feedback } = useReview(workspace)
  if (!data) return status
  const expectedReviews = selectedGrantReviews(data.rows, selected)
  const rows = data.rows.filter((row) => expectedReviews[row.clientId])
  function confirm(result: Result) {
    const id = crypto.randomUUID()
    review("批量审批 " + rows.length + " 个安装实例",
      <>
        <Summary result={result} />
        <Identifier name="批次 ID" id={id} />
        <Entries result={{ ...result, rows }} />
      </>,
      approveBatch(org, resource, id, { ...input, expectedReviews }), load,
      (next) => reviewsStillCurrent(next.rows, expectedReviews),
      () => lookup(id), () => lookup(id))
  }
  return (
    <>
      <Summary result={data} />
      <Flex gap="small" align="center" wrap>
        <Button onClick={() => select(data.rows.filter((r) => r.review).map((r) => r.clientId))}>选择全部可审批项</Button>
        <Button onClick={() => select([])}>清空选择</Button>
        <Button type="primary" disabled={!rows.length} onClick={() => confirm(data)}>核对已选 {rows.length} 项</Button>
      </Flex>
      <Entries result={data} selected={selected} select={select} />
      {feedback}
    </>
  )
}

export function GrantBatches(props: Scope) {
  const [resource, setResource] = useState("")
  const [consumer, setConsumer] = useState(props.organizationId)
  const [authority, setAuthority] = useState<InputList["authority"]>("resource")
  const [clients, setClients] = useState("")
  const [scopes, setScopes] = useState<string[]>([])
  const [request, preview] = useState<Request>()
  const [revision, advance] = useState(0)
  const [id, setId] = useState("")
  const [receipt, showReceipt] = useState("")
  const clientIds = clients.split(/[\s,，]+/).filter(Boolean)
  const consumerId = authority === "resource" ? consumer : props.organizationId
  const invalid = clientIds.length > 100 || !clientIds.every((v) => uuid.test(v)) || new Set(clientIds).size !== clientIds.length
  function lookup(value: string) {
    preview(undefined)
    setId(value)
    showReceipt(value)
  }
  function reset() {
    preview(undefined)
    showReceipt("")
  }
  return (
    <div className="app-fields">
      <label>API 资源 ID<Input value={resource} onChange={(e) => { setResource(e.target.value.trim()); reset() }} /></label>
      <div className="app-grid">
        <label>审批职责<Select value={authority} options={Object.entries(authorities).map(([value, label]) => ({ value, label }))}
          onChange={(value) => { setAuthority(value); reset() }} /></label>
        <label>使用组织 ID<Input disabled={authority !== "resource"} value={consumerId}
          onChange={(e) => { setConsumer(e.target.value.trim()); reset() }} /></label>
      </div>
      <label>追加权限<Select mode="tags" maxCount={64} tokenSeparators={[" ", ",", "，"]} value={scopes}
        placeholder="输入权限名后按回车" onChange={(values) => { setScopes(values); reset() }} /></label>
      <label>直属客户端 ID（{clientIds.length}/100）
        <Input.TextArea rows={4} value={clients} placeholder="每行一个 ID" onChange={(e) => { setClients(e.target.value); reset() }} />
      </label>
      {invalid && <Alert type="error" title="请提供不超过 100 个有效且不重复的客户端 ID" />}
      <div><Button type="primary" disabled={!uuid.test(resource) || !uuid.test(consumerId) || !scopes.length || !clientIds.length || invalid}
        onClick={() => { showReceipt(""); advance((n) => n + 1); preview({ resource, input: { clientIds, consumerId, authority, scopes } }) }}>
        预览审批清单
      </Button></div>
      {request && <ReviewList key={revision} {...props} request={request} lookup={lookup} />}
      <Flex wrap gap="small" align="end">
        <label>批次 ID<Input value={id} onChange={(e) => { setId(e.target.value.trim()); showReceipt("") }} /></label>
        <Button disabled={!uuid.test(resource) || !uuid.test(id)} onClick={() => lookup(id)}>查询审批回执</Button>
      </Flex>
      {receipt && <Receipt {...props} resource={resource} id={receipt} />}
    </div>
  )
}

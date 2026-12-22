import { Alert, Button, Flex, Table, type TableProps } from "antd"
import { useState } from "react"
import { Identifier, type Scope, useQuery, useReview } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import * as api from "./api.ts"

type Consent = Models["ApplicationConsent"]

const coverage = {
  none: "无组织同意",
  online: "组织同意仅覆盖在线访问",
  offline: "组织同意仍覆盖在线和离线访问",
}

export function ConsentList({ workspace, organizationId, clientId, source }: Scope & {
  clientId: string
  source: Models["ApplicationConsents"]["source"]
}) {
  const [after, page] = useState<string>()
  const query = api.listApplicationConsents(organizationId, clientId, source, after)
  const { data, status, reload } = useQuery(workspace, organizationId + clientId + source + (after ?? ""), query)
  const { review, feedback } = useReview(workspace)
  function withdraw(row: Consent) {
    const { consentId, review: expectedReview, memberId, organizationCoverage } = row
    if (!data || !consentId || !memberId || !expectedReview || !organizationCoverage) return
    review(
      "撤销个人同意",
      <Flex vertical gap="small">
        <Identifier name={"组织 · " + data.organizationName} id={organizationId} />
        <Identifier name={"应用 · " + data.clientName} id={clientId} />
        <Identifier name={"成员 · " + row.memberName} id={memberId} />
        <Identifier name={row.resourceName} id={row.resourceId} />
        <Identifier name={row.permission + (row.offline ? "（含离线）" : "（仅在线）")} id={row.scopeId} />
        <Alert type="warning" title={coverage[organizationCoverage]}
          description="仅撤销这项个人同意。已签发的令牌在离线验证时可能仍有效至过期。" />
      </Flex>,
      api.withdrawApplicationConsent(organizationId, clientId, { consentId, expectedReview }),
      query,
      (fresh) => fresh.items.some((item) => item.consentId === consentId && item.review === expectedReview),
      () => reload(),
      () => reload()
    )
  }
  const columns: TableProps<Consent>["columns"] = [
    { title: "API", render: (_, row) => <Identifier name={row.resourceName} id={row.resourceId} /> },
    { title: "权限", dataIndex: "permission" },
    { title: "访问范围", render: (_, row) => row.offline ? "含离线" : "仅在线" },
  ]
  if (source === "personal") {
    columns.unshift({ title: "成员", render: (_, row) =>
      <Identifier name={row.memberName ?? ""} id={row.memberId ?? ""} /> })
    columns.push(
      { title: "独立的组织同意", render: (_, row) => row.organizationCoverage && coverage[row.organizationCoverage] },
      { title: "操作", render: (_, row) => <Button danger onClick={() => withdraw(row)}>撤销个人同意</Button> }
    )
  }
  return (
    <Flex vertical gap="small">
      {status}
      {feedback}
      {data && (
        <>
          <Identifier name={"组织 · " + data.organizationName} id={organizationId} />
          <Identifier name={"应用 · " + data.clientName} id={clientId} />
          <Table size="small" columns={columns} dataSource={data.items} pagination={false}
            rowKey={(row) => row.consentId ?? row.scopeId} scroll={{ x: "max-content" }}
            locale={{ emptyText: source === "personal" ? "暂无个人同意" : "暂无组织同意" }} />
          <Flex gap="small">
            {after && <Button onClick={() => page(undefined)}>首页</Button>}
            {data.nextAfter && <Button onClick={() => page(data.nextAfter)}>下一页</Button>}
          </Flex>
        </>
      )}
    </Flex>
  )
}

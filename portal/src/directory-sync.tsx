import { Alert, Button, Flex, Table, Typography } from "antd"
import { useState } from "react"
import {
  client,
  headers,
  member,
  organization,
  RecordName,
  useCursor,
  useRead,
  useReview,
  type People,
  type Scope,
} from "./people.tsx"

const labels: Record<string, string> = {
  displayName: "显示名称",
  name: "姓名",
  englishName: "英文名",
  email: "邮箱",
  enterpriseEmail: "企业邮箱",
  employeeId: "工号",
  jobNumber: "工号",
  department: "主部门",
  jobTitle: "职位",
  employeeHireDate: "入职日期",
}

const advice: Record<string, string> = {
  pending: "等待同步，可立即重试",
  invalid: "格式有误，请在通讯录中更正后重试",
  empty: "通讯录中为空，请在上游补填后重试",
  unavailable: "未取得有效值，请检查通讯录资料、字段映射和可见范围",
  permission_denied: "缺少读取权限，请在上游为应用授权后重试，或取消该字段映射",
  rate_limited: "上游限流，请稍后重试",
  backoff: "同步暂缓，请稍后重试",
  source_unavailable: "请检查身份源是否启用、已授权，且成员在职",
  authorization_denied: "请检查身份源的应用凭据和授权",
  local_credentials: "请检查身份源的应用凭据",
  membership_unknown: "请核实成员的在职状态和通讯录可见范围",
  timeout: "请求超时，请稍后重试",
}

const usernameFailure = {
  missing: "未取得用户名来源字段，请检查通讯录资料和读取权限",
  invalid: "生成的用户名无效，请更正来源字段或手动设置用户名",
  taken: "生成的用户名已被占用，请手动设置其他用户名",
}

type Row = People["MemberSync"]
type Action = People["SyncRequest"]["action"]

export function DirectorySync({
  workspace,
  organizationId,
  open,
  changed,
}: Scope & { open: (id: string) => void; changed: () => void }) {
  const cursor = useCursor()
  const { review, feedback } = useReview(workspace)
  const [warning, warn] = useState("")
  const read = (signal: AbortSignal) =>
    client.GET(`${organization}/directory-sync`, {
      params: {
        path: { organizationId },
        header: headers(workspace),
        query: { after: cursor.after },
      },
      signal,
    })
  const { data, status, reload } = useRead(
    workspace,
    JSON.stringify([organizationId, cursor.after]),
    read
  )

  function recover(row: Row, action: Action) {
    if (!row.ready || !row.bindingId) return
    const { memberId, bindingId, mappingRevision, usernameSource } = row
    const profile = action === "retryProfile"
    warn("")
    review<People["SyncResult"]>({
      title: profile ? "重新读取映射资料" : "尝试补齐用户名",
      details: (
        <Flex vertical>
          <strong>{row.displayName}</strong>
          <Typography.Text copyable>{memberId}</Typography.Text>
          {row.providerName}
          {profile
            ? "将更新全部已映射字段，通讯录中明确为空的可选字段会清空。"
            : `按${labels[usernameSource]}生成登录用户名`}
        </Flex>
      ),
      check: async (signal) => {
        const page = await read(signal)
        const current = page.data?.items.find((item) => item.memberId === memberId)
        return !!current?.ready && current.bindingId === bindingId &&
          (profile
            ? current.mappingRevision === mappingRevision && current.problems.length > 0
            : current.missingUsername && current.usernameSource === usernameSource)
      },
      send: (signal, confirmation) =>
        client.POST(`${member}/directory-sync`, {
          params: { path: { organizationId, memberId }, header: headers(workspace, confirmation) },
          body: { action, bindingId, mappingRevision, usernameSource },
          signal,
        }),
      done: ({ outcome }) => {
        if (outcome !== "retried" && outcome !== "assigned") {
          warn(`${row.displayName} · ${usernameFailure[outcome]}`)
        }
        reload()
        changed()
      },
      failed: reload,
    })
  }

  return (
    <Flex vertical gap="small">
      <Flex justify="end">
        <Button onClick={reload}>刷新</Button>
      </Flex>
      {feedback}
      {warning && <Alert type="warning" title={warning} showIcon />}
      {status}
      {data && (
        <Table<Row>
          size="small"
          rowKey="memberId"
          dataSource={data.items}
          pagination={false}
          scroll={{ x: 620 }}
          locale={{ emptyText: "暂无同步问题" }}
          columns={[
            {
              title: "成员 / 主要身份源",
              width: 185,
              render: (_, row) => (
                <RecordName
                  record={{ id: row.memberId, displayName: row.displayName }}
                  compact={false}
                  open={() => open(row.memberId)}
                >
                  <Typography.Text type="secondary" title={row.providerId}>
                    {row.providerName ?? "本地管理"}
                  </Typography.Text>
                </RecordName>
              ),
            },
            {
              title: "字段与处理建议",
              render: (_, row) => (
                <Flex vertical gap="small">
                  {row.problems.map(({ field, source, reason }) => (
                    <div key={field}>
                      <strong>
                        {labels[field] ?? field}
                        {field !== source && `（来自${labels[source] ?? source}）`}
                      </strong>
                      <div>{advice[reason] ?? "读取失败，请检查身份源后重试"}</div>
                    </div>
                  ))}
                  {row.missingUsername && (
                    <div>
                      <strong>缺少登录用户名</strong>
                      <div>
                        {row.usernameSource === "none"
                          ? "可在成员详情中手动设置"
                          : row.ready
                            ? `可按${labels[row.usernameSource]}生成`
                            : advice.source_unavailable}
                      </div>
                    </div>
                  )}
                </Flex>
              ),
            },
            {
              title: "操作",
              width: 134,
              render: (_, row) => row.ready && (
                <Flex vertical gap="small">
                  {row.problems.length > 0 && (
                    <Button onClick={() => recover(row, "retryProfile")}>重试资料同步</Button>
                  )}
                  {row.missingUsername && row.usernameSource !== "none" && (
                    <Button onClick={() => recover(row, "fillUsername")}>补齐用户名</Button>
                  )}
                </Flex>
              ),
            },
          ]}
        />
      )}
      {cursor.controls(data?.nextAfter)}
    </Flex>
  )
}

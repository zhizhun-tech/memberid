import { Alert, Button, Input, Modal, Radio, Select, Switch, Table, Tag } from "antd"
import { useEffect, useRef, useState } from "react"
import type { operations } from "../../../contracts/generated/bff.js"
import { client, headers, message, useCursor, useRead, useReview } from "../people.tsx"
import { Identifier, type Scope, useQuery, uuid } from "./tasks.tsx"
import { getGroupVisibility } from "./uses.ts"
import { Selection } from "./selection.tsx"
import type { Models } from "./transport.ts"
import {
  type Access,
  type Decision,
  type Grant,
  type Rights,
  canReplace,
  canSetLevel,
  migration,
  replacement,
  unavailable,
} from "./directory-values.ts"

const collection = "/bff/v1/organizations/{organizationId}/directory-grants"
const item = `${collection}/{clientId}` as const
const decisions = `${item}/migration-decisions` as const
type Filter = NonNullable<operations["listDirectoryGrants"]["parameters"]["query"]>
type Target = Scope & { clientId: string }
const status = { active: "生效中", inactive: "未生效", pendingReview: "待审核" }
const access = { none: "不允许", lookup: "仅按 ID 查姓名", read: "完整读取" }
const actions = { revoke: "撤销待审权限", enroll: "接入并授权", grant: "按现有接入授权" }
const reasons: Record<string, string> = {
  organizationDisabled: "组织已停用",
  clientDisabled: "应用已停用",
  ineligibleProfile: "不具备客户端凭据条件",
  unpublished: "未开放接入",
  notEnrolled: "未接入",
  notGranted: "尚未授权",
  ownerRequired: "仅限所属组织",
  conflictingRelationship: "接入记录冲突",
  withdrawn: "已解除接入",
}

function summary(rights: Rights, count: number) {
  return (
    [
      rights.memberAccess === "read"
        ? "完整成员目录"
        : rights.memberAccess === "lookup" && access.lookup,
      rights.groupDirectoryRead && `成员组（${count}）`,
      rights.enrollmentRead && "接入组织",
    ]
      .filter(Boolean)
      .join("、") || "无"
  )
}

function Parties({ view }: { view: Grant }) {
  return (
    <div className="app-grid">
      <Identifier name={"应用 · " + view.displayName} id={view.clientId} />
      <Identifier name={"所属组织 · " + view.ownerName} id={view.ownerOrganizationId} />
      {view.publisherDomain && <span>已验证的发布者域名 · {view.publisherDomain}</span>}
      <Identifier name={"授权组织 · " + view.organizationName} id={view.organizationId} />
    </div>
  )
}

export function DirectoryGrants({ workspace, organizationId }: Scope) {
  const page = useCursor()
  const [id, input] = useState("")
  const [filter, set] = useState<Filter>({})
  const [selected, select] = useState("")
  const query = { ...filter, after: page.after, limit: 20 }
  const {
    data,
    status: loading,
    reload,
  } = useRead(workspace, JSON.stringify([organizationId, query]), (signal) =>
    client.GET(collection, {
      signal,
      params: { path: { organizationId }, query, header: headers(workspace) },
    })
  )
  function apply(change: Filter) {
    set({ ...filter, ...change })
    page.reset()
  }
  const valid = !id || uuid.test(id)
  return (
    <>
      <div className="app-toolbar">
        <h2>本组织的目录授权</h2>
        <Button onClick={reload}>刷新</Button>
      </div>
      <div className="app-fields">
        <div className="app-grid">
          <Input
            placeholder="完整应用 ID"
            aria-label="按应用 ID 筛选"
            allowClear
            status={valid ? undefined : "error"}
            value={id}
            onChange={(e) => {
              const value = e.target.value.trim()
              input(value)
              if (!value || uuid.test(value)) apply({ clientId: value || undefined })
            }}
          />
          <Select<Filter["status"]>
            aria-label="授权状态"
            placeholder="全部状态"
            allowClear
            options={Object.entries(status).map(([value, label]) => ({ value, label }))}
            value={filter.status}
            onChange={(value) => apply({ status: value })}
          />
          <Select<Filter["permission"]>
            aria-label="已配置权限"
            placeholder="全部权限"
            allowClear
            value={filter.permission}
            options={[
              { value: "lookup", label: "可查姓名（含完整读取）" },
              { value: "read", label: "完整成员目录" },
              { value: "groupDirectoryRead", label: "成员组目录" },
              { value: "enrollmentRead", label: "接入组织" },
            ]}
            onChange={(value) => apply({ permission: value })}
          />
        </div>
        {!valid && <span role="alert">请输入完整的应用 ID</span>}
        {valid && loading}
        {valid && data && (
          <>
            <Table
              rowKey="clientId"
              size="middle"
              pagination={false}
              scroll={{ x: 760 }}
              dataSource={data.items}
              locale={{ emptyText: "暂无匹配的目录授权" }}
              columns={[
                {
                  key: "name",
                  title: "应用名称",
                  render: (_, row) => <Identifier name={row.displayName} id={row.clientId} />,
                },
                { key: "owner", title: "所属组织", dataIndex: "ownerName" },
                { key: "publisher", title: "已验证的发布者域名", dataIndex: "publisherDomain" },
                {
                  key: "saved",
                  title: "已配置",
                  render: (_, row) => summary(row.configured, row.selectedGroupCount),
                },
                {
                  key: "effective",
                  title: "生效中",
                  render: (_, row) => summary(row.effective, row.selectedGroupCount),
                },
                {
                  key: "status",
                  title: "状态",
                  render: (_, row) => <Tag>{status[row.status]}</Tag>,
                },
                {
                  key: "action",
                  title: "操作",
                  render: (_, row) => (
                    <Button
                      type="link"
                      size="small"
                      aria-label={"审核 " + row.displayName + " " + row.clientId}
                      onClick={() => select(row.clientId)}
                    >
                      审核授权
                    </Button>
                  ),
                },
              ]}
            />
            {page.controls(data.nextAfter)}
          </>
        )}
      </div>
      {selected && (
        <DirectoryModal
          workspace={workspace}
          organizationId={organizationId}
          clientId={selected}
          close={() => {
            select("")
            reload()
          }}
        />
      )}
    </>
  )
}

export function DirectoryButton({ refresh, ...target }: Target & { refresh?: () => void }) {
  const [open, show] = useState(false)
  const [changed, saved] = useState(false)
  return (
    <>
      <Button
        onClick={() => {
          saved(false)
          show(true)
        }}
      >
        目录授权
      </Button>
      {open && (
        <DirectoryModal
          {...target}
          changed={() => saved(true)}
          close={() => {
            show(false)
            if (changed) refresh?.()
          }}
        />
      )}
    </>
  )
}

function DirectoryModal(props: Target & { close: () => void; changed?: () => void }) {
  const { workspace, organizationId, clientId, close } = props
  const path = { organizationId, clientId }
  const load = (signal: AbortSignal) =>
    client.GET(item, { signal, params: { path, header: headers(workspace) } })
  const { data, status: progress } = useRead(workspace, clientId, load)
  return (
    <Modal open width={760} title="目录授权" onCancel={close} footer={null}>
      {progress}
      {data && <Editor {...props} initial={data} />}
    </Modal>
  )
}

function Editor({
  workspace,
  organizationId,
  clientId,
  initial,
  changed,
}: Target & {
  initial: Grant
  changed?: () => void
}) {
  const [view, update] = useState(initial)
  const [edits, set] = useState<Partial<Rights>>({})
  const [decision, choose] = useState<Decision["decision"]>()
  const [level, approve] = useState<"lookup" | "read">()
  const [stale, block] = useState(false)
  const [busy, checking] = useState(false)
  const [error, report] = useState("")
  const reviewButton = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (stale) reviewButton.current?.focus()
  }, [stale])
  const { review, feedback } = useReview(workspace)
  const path = { organizationId, clientId }
  const read = (signal: AbortSignal) =>
    client.GET(item, { signal, params: { path, header: headers(workspace) } })
  const proposed = { ...view.configured, ...edits }
  const blocked = unavailable(view)
  const pending = view.pending
  const resolution = migration(view, decision, level)
  const title = resolution ? actions[resolution.decision] : "更改目录授权"
  const enabled = pending ? !!resolution : canReplace(view, proposed)
  const affected = resolution
    ? resolution.decision === "revoke"
      ? view.configured
      : { ...view.configured, memberAccess: resolution.memberAccess }
    : proposed

  async function reconcile() {
    checking(true)
    report("")
    try {
      const result = await read(AbortSignal.any([workspace.signal, AbortSignal.timeout(30000)]))
      if (!result.data) return report(message(result.error))
      update(result.data)
      if (decision && !result.data.pending?.decisions.includes(decision)) {
        choose(undefined)
        approve(undefined)
      }
      block(false)
    } catch {
      report(message())
    } finally {
      checking(false)
    }
  }

  function confirm() {
    if (!enabled || stale || busy) return
    review<Grant>({
      title,
      details: (
        <div className="app-preview">
          <Parties view={view} />
          <span>当前配置 · {summary(view.configured, view.selectedGroupCount)}</span>
          <strong>提交后 · {summary(affected, view.selectedGroupCount)}</strong>
          {resolution?.decision === "enroll" ? (
            <p className="app-danger">
              所属组织将看到本组织的名称和 ID。接入后将明确阻止成员登录。
            </p>
          ) : (
            <span>保留现有接入和登录策略，独立的管理员和身份源权限不变。</span>
          )}
          {resolution?.decision === "revoke" && (
            <span>待审记录将结束，已生效的独立权限不受影响。</span>
          )}
          {affected.memberAccess === "read" && (
            <span className="app-danger">
              应用可搜索并列出本组织所有成员的姓名和 ID，包括从未登录该应用的成员。
            </span>
          )}
          {affected.groupDirectoryRead && (
            <span>可读取所选 {view.selectedGroupCount} 个成员组的名称和 ID，不含成员名单。</span>
          )}
          {affected.enrollmentRead && (
            <span>应用可列出所属组织和所有接入组织的名称、ID 和关系。</span>
          )}
          {view.reason && view.reason !== "notGranted" && !resolution && (
            <span>当前未生效 · {reasons[view.reason]}</span>
          )}
        </div>
      ),
      check: async (signal) => JSON.stringify((await read(signal)).data) === JSON.stringify(view),
      send: (signal, confirmation) => {
        const params = { path, header: headers(workspace, confirmation) }
        return resolution
          ? client.POST(decisions, { signal, params, body: resolution })
          : client.PUT(item, { signal, params, body: replacement(view, proposed) })
      },
      failed: () => block(true),
      done: (saved) => {
        update(saved)
        set({})
        choose(undefined)
        approve(undefined)
        changed?.()
      },
    })
  }

  return (
    <div className="app-fields">
      <Parties view={view} />
      <div className="app-actions">
        <Tag>{status[view.status]}</Tag>
        <span>{{ owner: "自有应用", consumer: "已接入", none: "未接入" }[view.relationship]}</span>
        <span>{view.credentialReady ? "客户端凭据已就绪" : "客户端凭据不可用"}</span>
        <span>
          登录策略 ·{" "}
          {{ inherit: "继承", allow: "允许", block: "阻止", none: "未设置" }[view.signInPolicy]}
          {view.signInPolicy === "inherit" && (view.policyAllowsSignIn ? "（允许）" : "（阻止）")}
        </span>
        <span>修订 {view.revision}</span>
      </div>
      <div>
        <div>已配置 · {summary(view.configured, view.selectedGroupCount)}</div>
        <div>生效中 · {summary(view.effective, view.selectedGroupCount)}</div>
        {view.reason && <span className="app-danger">{reasons[view.reason] ?? view.reason}</span>}
      </div>
      {pending ? (
        <fieldset>
          <legend>升级待审 · 数据库版本 {pending.sourceVersion}</legend>
          <Disposition title="成员目录" value={pending.memberRead} />
          <Disposition title="成员组" value={pending.groupDirectoryRead} />
          <Disposition title="接入组织" value={pending.enrollmentRead} />
          <Radio.Group
            aria-label="处理方式"
            value={decision}
            options={pending.decisions.map((value) => ({ value, label: actions[value] }))}
            onChange={(e) => choose(e.target.value)}
          />
          {decision && decision !== "revoke" && pending.decisions.includes(decision) && (
            <Radio.Group
              aria-label="批准成员读取"
              value={level}
              options={levels.slice(1)}
              onChange={(e) => approve(e.target.value)}
            />
          )}
          {decision === "enroll" && pending.decisions.includes(decision) && (
            <Alert
              type="warning"
              showIcon
              title="接入会向应用所属组织披露本组织的名称和 ID，并阻止成员登录。"
            />
          )}
        </fieldset>
      ) : (
        view.relationship !== "none" && (
          <fieldset>
            <legend>成员目录</legend>
            <Radio.Group
              aria-label="成员目录"
              value={proposed.memberAccess}
              options={levels.map((option) => ({
                ...option,
                disabled: !canSetLevel(view, option.value),
              }))}
              onChange={({ target: { value } }) => set((old) => ({ ...old, memberAccess: value }))}
            />
            <div className="app-actions">
              <Switch
                aria-label="读取所选成员组"
                disabled={
                  blocked && !view.configured.groupDirectoryRead && !proposed.groupDirectoryRead
                }
                checked={proposed.groupDirectoryRead}
                onChange={(groupDirectoryRead) => set((old) => ({ ...old, groupDirectoryRead }))}
              />
              读取所选成员组（{view.selectedGroupCount}）
            </div>
            <details>
              <summary>查看可见成员组</summary>
              <GroupPreview
                workspace={workspace}
                organizationId={organizationId}
                clientId={clientId}
                view={view}
              />
            </details>
            {view.relationship === "owner" && (
              <div className="app-actions">
                <Switch
                  aria-label="读取接入组织"
                  disabled={blocked && !view.configured.enrollmentRead && !proposed.enrollmentRead}
                  checked={proposed.enrollmentRead}
                  onChange={(enrollmentRead) => set((old) => ({ ...old, enrollmentRead }))}
                />
                读取接入组织
              </div>
            )}
          </fieldset>
        )
      )}
      <div className="app-actions">
        <Button
          ref={reviewButton}
          type={stale ? "default" : "primary"}
          disabled={!enabled}
          aria-disabled={!enabled || stale || busy}
          onClick={confirm}
        >
          核对变更
        </Button>
        <Button loading={busy} onClick={() => void reconcile()}>
          刷新授权
        </Button>
        <Button
          onClick={() => {
            set({})
            choose(undefined)
            approve(undefined)
          }}
        >
          重置选择
        </Button>
      </div>
      {stale && (
        <Alert
          showIcon
          type="warning"
          title="请刷新授权。保留手动选择的草稿，核对最新权限后再提交。"
        />
      )}
      {error && <span role="alert">{error}</span>}
      {feedback}
    </div>
  )
}

const levels = (Object.keys(access) as Access[]).map((value) => ({ value, label: access[value] }))

function Disposition({ title, value }: { title: string; value: Models["DirectoryDisposition"] }) {
  const label = { retained: "已保留", inactive: "未生效", pendingReview: "待审核", invalid: "无效" }
  return (
    <span>
      {title} · {label[value.status]}
      {value.reason && " · " + (reasons[value.reason] ?? value.reason)}
    </span>
  )
}

function GroupPreview({ workspace, organizationId, clientId, view }: Target & { view: Grant }) {
  const { data, status } = useQuery(
    workspace,
    clientId + ":" + view.groupSelectionRevision,
    getGroupVisibility(organizationId, clientId)
  )
  if (!data) return status
  if (data.revision !== view.groupSelectionRevision)
    return <span role="alert">范围已变化，请刷新授权</span>
  return data.groups.length ? <Selection items={data.groups} /> : <span>没有可见成员组</span>
}

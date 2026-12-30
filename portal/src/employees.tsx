import { Alert, Button, Checkbox, Empty, Input, Select, Tag } from "antd"
import { useEffect, useRef, useState } from "react"
import { MemberProfile } from "./members.tsx"
import {
  client,
  headers,
  organization,
  useCursor,
  useRead,
  type People,
  type Scope,
} from "./people.tsx"
import {
  explain,
  inspect,
  ready,
  submitRows,
  type Candidate,
  type ImportAPI,
  type Row,
  type Source,
} from "./import-review.ts"

const ding = `${organization}/dingtalk-directory` as const
const fei = `${organization}/feishu-directory` as const
const labels = { dingtalk: "钉钉", feishu: "飞书" }
type Filter = "all" | Source["type"]
type Target = Scope & { source: Source }
type Bind = (source: Source, person: Candidate) => void

export default function Employees({
  workspace,
  organizationId,
  back,
  bind,
}: Scope & { back: () => void; bind?: Bind }) {
  const [filter, setFilter] = useState<Filter>("all")
  const [selected, choose] = useState<string>()
  const { data, status } = useRead<People["DirectorySourceList"]>(
    workspace,
    JSON.stringify([organizationId, filter]),
    (signal) => {
      const options = { params: { path: { organizationId }, header: headers(workspace) }, signal }
      if (filter === "dingtalk") return client.GET(`${ding}/sources`, options)
      if (filter === "feishu") return client.GET(`${fei}/sources`, options)
      return client.GET(`${organization}/directory/sources`, options)
    }
  )
  const sources = data?.items ?? []
  const source = sources.length === 1 ? sources[0] : sources.find((item) => item.id === selected)
  return (
    <div className="people-section">
      <div className="people-title">
        <h2>{bind ? "从通讯录绑定" : "从通讯录添加"}</h2>
        <Button onClick={back}>{bind ? "返回凭据绑定" : "返回成员列表"}</Button>
      </div>
      <div className="people-tools people-section">
        <label className="people-label">
          平台
          <Select<Filter>
            aria-label="平台"
            value={filter}
            onChange={(value) => {
              choose(undefined)
              setFilter(value)
            }}
            options={[
              { label: "全部来源", value: "all" },
              { label: "钉钉", value: "dingtalk" },
              { label: "飞书", value: "feishu" },
            ]}
          />
        </label>
        <label className="people-label grow">
          身份源
          <Select
            aria-label="身份源"
            placeholder="选择身份源"
            disabled={!sources.length}
            value={source?.id}
            onChange={choose}
            options={sources.map((item) => ({
              value: item.id,
              label: [labels[item.type], item.displayName, item.clientId].join(" · "),
            }))}
          />
        </label>
      </div>
      {status}
      {data && !sources.length && <Empty description="暂无可用身份源" />}
      {source && bind && (
        <Search
          key={source.id}
          source={source}
          organizationId={organizationId}
          workspace={workspace}
          bind={bind}
        />
      )}
      {source && !bind && (
        <Import
          key={source.id}
          source={source}
          organizationId={organizationId}
          workspace={workspace}
        />
      )}
    </div>
  )
}

function operations(
  { workspace, organizationId, source }: Target,
  lifetime: AbortSignal
): ImportAPI {
  const params = { path: { organizationId }, header: headers(workspace) }
  const providerId = source.id
  const timeout = () => AbortSignal.any([lifetime, AbortSignal.timeout(30000)])
  return {
    evidence({ selection }) {
      const options = { params, body: { providerId, selection }, signal: timeout() }
      return source.type === "dingtalk"
        ? client.POST(`${ding}/batch-evidence`, options)
        : client.POST(`${fei}/batch-evidence`, options)
    },
    review(evidence) {
      const options = { params, body: { providerId, evidence }, signal: timeout() }
      return source.type === "dingtalk"
        ? client.POST(`${ding}/batch-preview`, options)
        : client.POST(`${fei}/batch-preview`, options)
    },
    confirm({ selection }, confirmation) {
      const options = { params, body: { providerId, selection, confirmation }, signal: timeout() }
      return source.type === "dingtalk"
        ? client.POST(`${ding}/batch-confirm`, options)
        : client.POST(`${fei}/batch-confirm`, options)
    },
  }
}

function Import(target: Target) {
  const { source, workspace, organizationId } = target
  const [rows, setRows] = useState<Row[]>([])
  const [stage, setStage] = useState<"search" | "preview" | "results">("search")
  const [progress, setProgress] = useState("")
  const [profile, open] = useState<string>()
  const [createdOnly, filter] = useState(false)
  const active = useRef<AbortController | null>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => () => active.current?.abort(), [])
  useEffect(() => {
    if (!profile) heading.current?.focus()
  }, [stage, profile])
  const finished = rows.filter((row) => row.result)
  const selected = rows.filter((row) => !row.result)
  const count = rows.filter(ready).length
  const busy = !!progress
  function select(person: Candidate, checked: boolean) {
    setRows((current) =>
      checked
        ? [...current, { person }]
        : current.filter((row) => row.person.employeeId !== person.employeeId)
    )
  }
  function edit() {
    setRows(rows.map((row) => (row.result ? row : { person: row.person })))
    setStage("search")
  }
  // Removing a row can resolve a username collision. Discard every pending
  // decision and compare the remaining employees together before any write.
  async function run(submit: boolean, omit?: string) {
    if (active.current || !source.canProvision || workspace.signal.aborted) return
    const people = selected.filter((row) => row.person.employeeId !== omit).map((row) => row.person)
    if (!people.length) {
      setRows(finished)
      setStage(finished.length ? "results" : "search")
      return
    }
    const controller = new AbortController()
    active.current = controller
    const signal = AbortSignal.any([workspace.signal, controller.signal])
    const api = operations(target, signal)
    filter(false)
    try {
      if (submit) {
        setStage("results")
        setProgress("正在添加")
        await submitRows(api, rows, signal, setRows)
      } else {
        setStage("preview")
        setRows([...finished, ...people.map((person) => ({ person }))])
        const publish = (n: number) => {
          if (!signal.aborted) setProgress(`正在核验 ${n} / ${people.length}`)
        }
        publish(0)
        const checked = await inspect(api, people, signal, publish)
        if (!signal.aborted) setRows([...finished, ...checked])
      }
    } finally {
      active.current = null
      if (!signal.aborted) setProgress("")
    }
  }
  if (profile)
    return (
      <MemberProfile
        workspace={workspace}
        organizationId={organizationId}
        memberId={profile}
        back={() => open(undefined)}
        backLabel="返回导入结果"
      />
    )
  return (
    <section>
      <div className="people-title">
        <h3 ref={heading} tabIndex={-1}>
          {stage === "search" ? "查找员工" : stage === "preview" ? "确认成员信息" : "添加结果"}
        </h3>
        {source.canProvision ? (
          <div className="people-tools">
            {stage === "search" ? (
              <>
                <span>已选 {selected.length} / 50</span>
                <Button type="primary" disabled={!selected.length} onClick={() => void run(false)}>
                  预览名单
                </Button>
              </>
            ) : (
              <>
                <Button disabled={busy} onClick={edit}>
                  调整名单
                </Button>
                {!!selected.length && (
                  <Button disabled={busy} onClick={() => void run(false)}>
                    重新预览
                  </Button>
                )}
                {stage === "preview" && (
                  <Button type="primary" disabled={busy || !count} onClick={() => void run(true)}>
                    确认添加 {count} 人
                  </Button>
                )}
              </>
            )}
          </div>
        ) : (
          <Tag>仅可搜索</Tag>
        )}
      </div>
      {stage === "search" ? (
        <Search {...target} rows={rows} select={select} />
      ) : (
        <>
          <div className="people-outcome" role="status">
            {progress ||
              (stage === "preview"
                ? `待新建 ${rows.filter((r) => ready(r) && !r.preview?.reuse).length} 人 · 待复用 ${rows.filter((r) => ready(r) && r.preview?.reuse).length} 人 · 跳过 ${selected.length - count} 人`
                : `已新建 ${finished.filter((r) => r.result?.created).length} 人 · 已复用 ${finished.filter((r) => !r.result?.created).length} 人 · 未完成 ${selected.length} 人`)}
          </div>
          {rows.some((row) => ready(row) && !row.preview?.reuse) && (
            <Alert
              type="warning"
              showIcon
              title="新建成员不会与已有账号合并。已有账号的员工可登录后自行绑定。"
            />
          )}
          {stage === "results" && finished.some((row) => row.result?.created) && (
            <Checkbox checked={createdOnly} onChange={(e) => filter(e.target.checked)}>
              仅显示新建成员
            </Checkbox>
          )}
          {rows
            .filter((row) => !createdOnly || row.result?.created)
            .map((row) => (
              <div key={row.person.employeeId} className="people-row">
                <div>
                  <Employee person={row.person} />
                  <Outcome {...row} />
                </div>
                {row.result ? (
                  <Button disabled={busy} onClick={() => open(row.result?.memberId)}>
                    查看成员
                  </Button>
                ) : (
                  <Button disabled={busy} onClick={() => void run(false, row.person.employeeId)}>
                    移除
                  </Button>
                )}
              </div>
            ))}
        </>
      )}
    </section>
  )
}

function Search({
  workspace,
  organizationId,
  source,
  rows = [],
  select,
  bind,
}: Target & {
  rows?: Row[]
  select?: (person: Candidate, checked: boolean) => void
  bind?: Bind
}) {
  const cursor = useCursor()
  const [draft, setDraft] = useState("")
  const [query, apply] = useState("")
  const { data, status, loading, reload } = useRead<People["EmployeeSearchResult"]>(
    workspace,
    JSON.stringify([query, cursor.after]),
    async (signal) => {
      if (!query) return { data: { items: [] } }
      const options = {
        params: { path: { organizationId }, header: headers(workspace) },
        body: { providerId: source.id, query, offset: Number(cursor.after ?? 0) },
        signal,
      }
      return source.type === "dingtalk"
        ? client.POST(`${ding}/search`, options)
        : client.POST(`${fei}/search`, options)
    },
    explain
  )
  const chosen = rows.filter((row) => !row.result)
  return (
    <>
      <form
        className="people-tools people-section"
        onSubmit={(e) => {
          e.preventDefault()
          if (!draft.trim()) return
          cursor.reset()
          apply(draft.trim())
          reload()
        }}
      >
        <label className="people-label grow">
          姓名、工号或员工 ID
          <Input value={draft} onChange={(e) => setDraft(e.target.value)} allowClear />
        </label>
        <Button htmlType="submit" disabled={!draft.trim()} loading={loading && !!query}>
          搜索
        </Button>
      </form>
      {!!chosen.length && (
        <div className="people-tools">
          {chosen.map(({ person }) => (
            <Button
              key={person.employeeId}
              size="small"
              style={{
                maxWidth: "100%",
                whiteSpace: "normal",
                height: "auto",
                overflowWrap: "anywhere",
              }}
              title={person.employeeId}
              aria-label={`移除 ${person.displayName} ${person.employeeId}`}
              onClick={() => select?.(person, false)}
            >
              {person.displayName || person.employeeId} ×
            </Button>
          ))}
        </div>
      )}
      {query && status}
      {query && data && (
        <>
          {!data.items.length && <Empty description="没有匹配的员工" />}
          {data.items.map((person) => {
            const row = rows.find((item) => item.person.employeeId === person.employeeId)
            return (
              <div key={person.employeeId} className="people-row">
                <Employee person={person} />
                {bind ? (
                  <Button disabled={!source.canProvision} onClick={() => bind(source, person)}>
                    绑定
                  </Button>
                ) : row?.result ? (
                  <Tag>已处理</Tag>
                ) : (
                  source.canProvision && (
                    <Checkbox
                      aria-label={`选择 ${person.displayName} ${person.employeeId}`}
                      checked={!!row}
                      disabled={!row && chosen.length >= 50}
                      onChange={(e) => select?.(person, e.target.checked)}
                    >
                      选择
                    </Checkbox>
                  )
                )}
              </div>
            )
          })}
          {cursor.controls(data.nextOffset?.toString())}
        </>
      )}
    </>
  )
}

function Employee({ person }: { person: Candidate }) {
  return (
    <div>
      <strong>{person.displayName || person.employeeId}</strong>
      <code>
        {[person.department, person.title, person.jobNumber, person.employeeId]
          .filter(Boolean)
          .join(" · ")}
      </code>
    </div>
  )
}

const issues: Record<string, string> = {
  batchConflict: "同批用户名冲突",
  taken: "用户名已被占用",
  missing: "未获取到用户名来源字段",
  invalid: "用户名来源字段格式无效",
}
function Outcome({ preview, issue, result }: Row) {
  const status = result ?? preview
  const reason = status?.usernameIssue
  return (
    <div>
      {result ? (
        <>
          <Tag color="success">{result.created ? "已新建成员" : "已复用成员"}</Tag>
          <code>{result.memberId}</code>
        </>
      ) : issue ? (
        <span role="status">{issue}</span>
      ) : preview ? (
        <Tag>
          {preview.rejectCreation ? "跳过" : preview.reuse ? "将复用已绑定成员" : "将新建成员"}
        </Tag>
      ) : null}
      {preview?.username && <span>预计用户名 {preview.username}</span>}
      {reason && (
        <div>
          {issues[reason] ?? reason}
          {preview?.rejectCreation ? "，无法创建" : result ? "，已留空" : "，将留空"}
        </div>
      )}
      {status?.waiting === "acceptance" && "等待接受邀请"}
      {status?.waiting === "activation" && "等待激活"}
    </div>
  )
}

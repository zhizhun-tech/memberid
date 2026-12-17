import { useEffect, useState, useRef } from "react"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { RecordIdentifier, RequestReference } from "@/components/directory"
import { directoryErrorMessage } from "@/dingtalk-directory-error"
import { RequestError } from "@/request-error"
import { Link } from "@/navigation"
import { routeURL } from "@/routes"

type Source = {
  type: "feishu" | "dingtalk"
  canProvision: boolean
  id: string
  displayName: string
  clientId: string
}

type Candidate = {
  selection: string
  displayName: string
  employeeId: string
  jobNumber?: string
  department?: string
  title?: string
}
type Page = { items: Candidate[]; nextOffset?: number }
type Request = <T>(path: string, init?: RequestInit) => Promise<T>
const waitingLabel = (value?: string) =>
  value === "acceptance"
    ? "等待接受邀请"
    : value === "activation"
      ? "等待激活"
      : ""
const stateLabels = {
  create: "将新建",
  reuse: "将复用已绑定成员",
  skip: "跳过",
  failed: "核验或提交失败",
  changed: "需重新检查",
  unprocessed: "未处理",
  created: "已添加新成员",
  reused: "已绑定现有成员",
}
type BatchRow = {
  person: Candidate
  state: keyof typeof stateLabels
  result?: ProvisioningResult
  preview?: Preview
  problem?: string
  evidence?: string
}
type Preview = {
  index: number
  confirmation?: string
  waiting?: string
  username?: string
  usernameIssue?: string
  rejectCreation?: boolean
  reuse?: boolean
}
const usernameIssues: Record<string, string> = {
  batchConflict: "同批用户名冲突",
  taken: "用户名已被占用",
  missing: "未获取到用户名来源字段",
  invalid: "用户名来源字段格式无效",
}
type ProvisioningResult = {
  waiting?: string
  memberId: string
  created: boolean
  usernameIssue?: string
}
type Props = {
  org: string
  csrf: string
  request: Request
  onProvisioned: () => void
}

export function MemberDirectory(props: Props) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        从通讯录添加
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        {open && <DirectoryPicker {...props} />}
      </Dialog>
    </>
  )
}
function DirectoryPicker({ org, csrf, request, onProvisioned }: Props) {
  const base = `/api/organizations/${encodeURIComponent(org)}`
  const [sources, setSources] = useState<Source[]>()
  const [chosenSource, setChosenSource] = useState<string | null>(null)
  const source =
    sources?.length === 1
      ? sources[0]
      : sources?.find((p) => p.id === chosenSource)
  const sourceLabel = (item: Source) =>
    (item.type === "feishu" ? "飞书 · " : "钉钉 · ") +
    (sources?.some(
      (p) => p.id !== item.id && p.displayName === item.displayName
    )
      ? `${item.displayName} · ${item.clientId}`
      : item.displayName)
  const [query, setQuery] = useState("")
  const [page, setPage] = useState<Page>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{
    message?: string
    searchPermission?: Source
    requestReference?: string
  }>()
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    void request<{ items: Source[] }>(base + "/directory/sources", {
      signal,
    })
      .then(({ items }) => {
        if (!signal.aborted) setSources(items)
      })
      .catch((error: unknown) => {
        if (signal.aborted) return
        setSources([])
        setError({
          message: directoryErrorMessage(
            error,
            "无法加载身份源，请关闭后重试。"
          ),
        })
      })
    return () => controller.abort()
  }, [base, request])
  function explain(error: unknown, fallback: string) {
    const message = directoryErrorMessage(error, fallback)
    return source?.type === "feishu"
      ? message.replaceAll("钉钉", "飞书")
      : message
  }
  const post = <T,>(path: string, body: unknown) =>
    request<T>(base + "/" + source?.type + "-directory/" + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
    })
  async function search(offset = 0) {
    if (!source || !query.trim() || busy) return
    setBusy(true)
    setError(undefined)
    if (!offset) setPage(undefined)
    try {
      const next = await post<Page>("search", {
        providerId: source.id,
        query: query.trim(),
        offset,
      })
      setPage((prev) =>
        offset
          ? { ...next, items: [...(prev?.items ?? []), ...next.items] }
          : next
      )
    } catch (error) {
      if (
        error instanceof RequestError &&
        error.status === 403 &&
        error.code === "directory_permission_denied" &&
        error.operation === "employeeSearch"
      ) {
        setError({
          searchPermission: source,
          requestReference: error.requestReference,
        })
      } else {
        setError({
          message: explain(error, "查询失败，请稍后重试。"),
          requestReference:
            error instanceof RequestError ? error.requestReference : undefined,
        })
      }
    } finally {
      setBusy(false)
    }
  }
  const [selected, setSelected] = useState<Candidate[]>([])
  const [rows, setRows] = useState<BatchRow[]>([])
  const [stage, setStage] = useState<"choose" | "review" | "results">("choose")
  const [createdOnly, setCreatedOnly] = useState(false)
  const [progress, setProgress] = useState("")
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  const picked = (person: Candidate) =>
    selected.some((s) => s.employeeId === person.employeeId)
  function toggle(person: Candidate) {
    if (busy || !source?.canProvision) return
    if (picked(person))
      setSelected(
        selected.filter((item) => item.employeeId !== person.employeeId)
      )
    else if (selected.length < 50) setSelected([...selected, person])
  }

  async function processRows(
    items: BatchRow[],
    operation: (row: BatchRow) => Promise<void>,
    label: string,
    publish?: () => void
  ) {
    let next = 0,
      done = 0,
      stop = false
    setProgress(label + " 0 / " + items.length)
    async function worker() {
      while (alive.current && !stop && next < items.length) {
        const row = items[next++]
        try {
          await operation(row)
        } catch (cause) {
          row.state = "failed"
          row.problem = explain(cause, "无法核验，请重试")
          if (cause instanceof RequestError) {
            if (
              cause.status === 401 ||
              cause.code === "forbidden" ||
              cause.code === "invalid_csrf"
            ) {
              stop = true
              row.state = "unprocessed"
              setError({ message: "已停止提交，请检查当前权限和登录状态。" })
            } else if (cause.code === "review_changed") {
              row.state = "changed"
              row.problem = "核验结果已变化，请重新预览"
            } else if (cause.code === "directory_ineligible") {
              row.state = "skip"
              row.problem = "员工或连接当前不可用"
            } else if (
              cause.code === "conflict" ||
              cause.code === "directory_identity_unverified"
            ) {
              row.state = "skip"
              row.problem = "身份或绑定无法确认，请重新选择"
            }
          }
        }
        publish?.()
        setProgress(label + " " + ++done + " / " + items.length)
      }
    }
    await Promise.all([worker(), worker()])
    return !stop && alive.current
  }

  async function review(people: Candidate[], keep: BatchRow[] = []) {
    if (!source?.canProvision || busy || !people.length) return
    setBusy(true)
    setError(undefined)
    setStage("review")
    setCreatedOnly(false)
    const items: BatchRow[] = people.map((person) => ({
      person,
      state: "unprocessed",
    }))
    setRows([...keep, ...items.map((r) => ({ ...r }))])
    try {
      const completed = await processRows(
        items,
        async (row) => {
          const result = await post<{ evidence: string }>("batch-evidence", {
            providerId: source.id,
            selection: row.person.selection,
          })
          row.evidence = result.evidence
        },
        "正在核验"
      )
      const verified = items.filter((r) => r.evidence)
      if (completed && verified.length) {
        const reply = await post<{ items: Preview[] }>("batch-preview", {
          providerId: source.id,
          evidence: verified.map((r) => r.evidence),
        })
        for (const v of reply.items) {
          const row = verified[v.index]
          row.preview = v
          row.state = v.rejectCreation ? "skip" : v.reuse ? "reuse" : "create"
        }
      }
    } catch (e) {
      setError({ message: explain(e, "无法完成整批预览，请重试。") })
    } finally {
      setRows([...keep, ...items])
      setProgress("")
      setBusy(false)
    }
  }

  async function confirmRows(retry = false) {
    if (!source?.canProvision || busy) return
    setBusy(true)
    setError(undefined)
    setStage("results")
    setCreatedOnly(false)
    const current = rows.map((row) => ({ ...row }))
    const ready = current.filter(
      (r) =>
        r.preview?.confirmation &&
        (retry
          ? r.state === "failed"
          : r.state === "create" || r.state === "reuse")
    )
    for (const row of ready) {
      row.state = "unprocessed"
      row.problem = undefined
    }
    function publish() {
      setRows(current.map((r) => ({ ...r })))
    }
    publish()
    try {
      await processRows(
        ready,
        async (row) => {
          const result = await post<ProvisioningResult>("batch-confirm", {
            providerId: source.id,
            selection: row.person.selection,
            confirmation: row.preview?.confirmation,
          })
          row.result = result
          row.state = result.created ? "created" : "reused"
        },
        "正在添加",
        publish
      )
    } finally {
      publish()
      setBusy(false)
      setProgress("")
      if (ready.some((row) => row.result)) onProvisioned()
    }
  }

  function remove(person: Candidate) {
    const rest = rows.filter(
      (row) => row.person.employeeId !== person.employeeId
    )
    const people = rest.filter((r) => !r.result).map((r) => r.person)
    setSelected(people)
    if (people.length)
      void review(
        people,
        rest.filter((r) => r.result)
      )
    else {
      setRows(rest)
      setStage(rest.length ? "results" : "choose")
    }
  }
  const counts = (state: BatchRow["state"]) =>
    rows.filter((r) => r.state === state).length
  const successes = rows.filter((r) => r.result)
  const ready = counts("create") + counts("reuse")
  const retryable = rows.filter(
    (r) => r.state === "failed" && r.preview?.confirmation
  )
  const needsReview = rows.filter(
    (r) =>
      r.state === "changed" ||
      r.state === "unprocessed" ||
      (r.state === "failed" && !r.preview?.confirmation)
  )
  const summary =
    stage === "review"
      ? "预计新建 " +
        counts("create") +
        " · 复用 " +
        counts("reuse") +
        " · 跳过 " +
        counts("skip") +
        " · 无法核验 " +
        counts("failed")
      : "已新建 " +
        counts("created") +
        " · 已复用 " +
        counts("reused") +
        " · 跳过 " +
        counts("skip") +
        " · 失败 " +
        counts("failed") +
        " · 未处理 " +
        counts("unprocessed") +
        " · 需复核 " +
        counts("changed")
  return (
    <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
      <DialogHeader>
        <DialogTitle>从通讯录添加成员</DialogTitle>
      </DialogHeader>
      {stage !== "choose" ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="text-sm">
              {source ? sourceLabel(source) : ""}
            </strong>
            <span className="text-sm" role="status">
              {progress || summary}
            </span>
          </div>
          {stage === "review" && counts("create") > 0 && (
            <p className="text-sm">
              管理员无法将新身份绑定到指定成员。已有账号的员工可登录后自行绑定。
            </p>
          )}
          <div className="max-h-[48vh] divide-y overflow-auto rounded-md border">
            {rows
              .filter((row) => !createdOnly || row.result?.created)
              .map(({ person, state, preview, result, problem }) => (
                <div
                  key={person.employeeId}
                  className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm"
                >
                  <div className="min-w-0 flex-1 break-words">
                    <strong>{person.displayName || person.employeeId}</strong>
                    <p className="text-xs text-muted-foreground">
                      {[
                        person.department,
                        person.title,
                        person.jobNumber,
                        person.employeeId,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </p>
                    {result && (
                      <RecordIdentifier
                        value={result.memberId}
                        label="成员 ID"
                      />
                    )}
                  </div>
                  <div className="max-w-64 min-w-28 break-words">
                    <span className="font-medium">{stateLabels[state]}</span>
                    {problem ? (
                      <p>{problem}</p>
                    ) : (
                      <>
                        {preview?.username && state === "create" && (
                          <p>预计用户名 {preview.username}</p>
                        )}
                        {preview?.usernameIssue && (
                          <p>
                            {usernameIssues[preview.usernameIssue]}
                            {preview.rejectCreation
                              ? "，无法创建"
                              : result
                                ? "，已留空"
                                : "，将留空"}
                          </p>
                        )}
                        {(result?.waiting || preview?.waiting) && (
                          <p>
                            {waitingLabel(result?.waiting ?? preview?.waiting)}
                          </p>
                        )}
                      </>
                    )}
                  </div>
                  {result ? (
                    <Button
                      variant="link"
                      nativeButton={false}
                      render={
                        <Link
                          href={routeURL({
                            view: "members",
                            org,
                            member: result.memberId,
                          })}
                        />
                      }
                    >
                      查看成员
                    </Button>
                  ) : stage === "review" ? (
                    <Button
                      variant="ghost"
                      disabled={busy}
                      onClick={() => remove(person)}
                    >
                      移除
                    </Button>
                  ) : null}
                </div>
              ))}
          </div>
          {error?.message && <p role="alert">{error.message}</p>}
          <div className="flex flex-wrap gap-2">
            {!successes.length && (
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => {
                  setStage("choose")
                  setRows([])
                  setError(undefined)
                }}
              >
                返回选择
              </Button>
            )}
            {counts("created") > 0 && (
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setCreatedOnly(!createdOnly)}
              >
                {createdOnly ? "查看全部结果" : "查看新建成员"}
              </Button>
            )}
            {stage === "review" && (
              <Button
                disabled={busy || !ready}
                onClick={() => void confirmRows()}
              >
                确认添加
              </Button>
            )}
            {stage === "results" && retryable.length > 0 && (
              <Button disabled={busy} onClick={() => void confirmRows(true)}>
                仅重试失败项
              </Button>
            )}
            {needsReview.length > 0 && !busy && (
              <Button
                variant="outline"
                onClick={() => {
                  const retry =
                    stage === "review"
                      ? rows.filter((r) => !r.result)
                      : needsReview
                  void review(
                    retry.map((r) => r.person),
                    rows.filter((r) => !retry.includes(r))
                  )
                }}
              >
                重新预览
              </Button>
            )}
          </div>
        </>
      ) : (
        <>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              void search()
            }}
          >
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="dt-source">身份源</FieldLabel>
                <Select
                  value={source?.id ?? null}
                  disabled={busy || (sources?.length ?? 0) < 2}
                  onValueChange={(v) => {
                    setChosenSource(v)
                    setQuery("")
                    setSelected([])
                    setPage(undefined)
                    setError(undefined)
                  }}
                >
                  <SelectTrigger id="dt-source">
                    <SelectValue>
                      {source
                        ? sourceLabel(source)
                        : sources === undefined
                          ? "正在加载…"
                          : sources.length
                            ? "选择身份源"
                            : "无可用身份源"}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {sources?.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {sourceLabel(p)}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field>
                <FieldLabel htmlFor="dt-name">
                  {source?.type === "feishu"
                    ? "员工姓名或员工标识"
                    : "员工姓名或工号"}
                </FieldLabel>
                <div className="flex gap-2">
                  <Input
                    id="dt-name"
                    disabled={!source}
                    maxLength={128}
                    readOnly={busy}
                    value={query}
                    onChange={(e) => {
                      setQuery(e.target.value)
                      setPage(undefined)
                      setError(undefined)
                    }}
                  />
                  <Button
                    type="submit"
                    disabled={!source || busy || !query.trim()}
                  >
                    {error?.searchPermission ? "重新查询" : "查询"}
                  </Button>
                </div>
              </Field>
            </FieldGroup>
          </form>
          {page && (
            <div className="max-h-64 overflow-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>员工</TableHead>
                    <TableHead>部门</TableHead>
                    <TableHead>职位</TableHead>
                    <TableHead>工号</TableHead>
                    <TableHead>员工标识</TableHead>
                    <TableHead>选择</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {page.items.map((person) => (
                    <TableRow key={person.selection}>
                      <TableCell>{person.displayName}</TableCell>
                      <TableCell>{person.department || "—"}</TableCell>
                      <TableCell>{person.title || "—"}</TableCell>
                      <TableCell>{person.jobNumber || "—"}</TableCell>
                      <TableCell>{person.employeeId}</TableCell>
                      <TableCell>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={
                            busy ||
                            !source?.canProvision ||
                            (!picked(person) && selected.length >= 50)
                          }
                          aria-pressed={picked(person)}
                          onClick={() => toggle(person)}
                        >
                          {picked(person) ? "已选择" : "选择"}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {!page.items.length && <p>未找到可见员工</p>}
              {page.nextOffset !== undefined && (
                <Button
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void search(page.nextOffset)}
                >
                  加载更多
                </Button>
              )}
            </div>
          )}
          {error?.searchPermission?.type === "feishu" ? (
            <p role="alert">
              请在飞书开放平台开通 directory:employee:search 权限并发布应用。
            </p>
          ) : error?.searchPermission ? (
            <FieldGroup className="gap-2">
              <p role="status">
                身份源「{error.searchPermission.displayName}」（Client ID：
                {error.searchPermission.clientId}）缺少
                <strong>企业通讯录搜索权限</strong>。
              </p>
              <RecordIdentifier
                label="权限码"
                value="qyapi_addresslist_search"
              />
              <p>
                在
                <a
                  className="underline"
                  href="https://open-dev.dingtalk.com/"
                  target="_blank"
                  rel="noreferrer"
                >
                  钉钉开发者后台
                </a>
                打开该应用，进入「权限管理」，搜索并开通此权限。如平台要求发布，请发布新版本后重新查询。
              </p>
            </FieldGroup>
          ) : (
            <p role="status" className="min-h-6">
              {error?.message ||
                (sources?.length === 0
                  ? "本组织没有已启用并获授权的身份源。"
                  : busy
                    ? "正在处理…"
                    : selected.length
                      ? "已选择 " + selected.length + " / 50"
                      : "")}
            </p>
          )}
          {error?.requestReference && (
            <RequestReference value={error.requestReference} />
          )}
          {source && !source.canProvision && <p>仅可搜索员工</p>}
          {selected.length > 0 && (
            <div className="flex max-h-28 flex-wrap gap-1 overflow-auto">
              {selected.map((p) => (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  key={p.employeeId}
                  onClick={() => toggle(p)}
                >
                  {p.displayName} · {p.employeeId} ×
                </Button>
              ))}
            </div>
          )}
          <Button
            disabled={!source?.canProvision || busy || !selected.length}
            onClick={() => void review(selected)}
          >
            预览
          </Button>
        </>
      )}
    </DialogContent>
  )
}

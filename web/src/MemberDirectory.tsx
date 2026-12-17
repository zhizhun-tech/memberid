import { useEffect, useState } from "react"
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
type Preview = {
  waiting?: string
  username?: string
  usernameIssue?: string
  rejectCreation?: boolean
  reuse?: boolean
}
const usernameIssues: Record<string, string> = {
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
  const [preview, setPreview] = useState<Preview>()
  const [picked, setPicked] = useState<Candidate>()
  const [result, setResult] = useState<ProvisioningResult>()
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
    setPicked(undefined)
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
  async function choose(person: Candidate) {
    if (busy || !source) return
    setBusy(true)
    setPicked(person)
    setError(undefined)
    setPreview(undefined)
    try {
      setPreview(
        await post<Preview>("preview", {
          providerId: source.id,
          selection: person.selection,
        })
      )
    } catch (e) {
      setError({
        message: explain(e, "无法预览，请重新查询。"),
        requestReference:
          e instanceof RequestError ? e.requestReference : undefined,
      })
    } finally {
      setBusy(false)
    }
  }
  async function provision() {
    if (!picked || !source || busy) return
    setBusy(true)
    setError(undefined)
    try {
      const item = await post<ProvisioningResult>("provision", {
        providerId: source.id,
        selection: picked.selection,
      })
      setResult(item)
      onProvisioned()
    } catch (error) {
      setError({
        message: explain(error, "未能确认该员工，请重新查询。"),
        requestReference:
          error instanceof RequestError ? error.requestReference : undefined,
      })
    } finally {
      setBusy(false)
    }
  }
  return (
    <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
      <DialogHeader>
        <DialogTitle>从通讯录添加成员</DialogTitle>
      </DialogHeader>
      {result ? (
        <>
          <p role="status">
            {result.created
              ? `已添加新成员「${picked?.displayName}」`
              : `「${picked?.displayName}」已绑定现有成员`}
          </p>
          {result.waiting && <p>{waitingLabel(result.waiting)}</p>}{" "}
          {result.usernameIssue && (
            <p>{usernameIssues[result.usernameIssue]}，用户名已留空</p>
          )}
          <RecordIdentifier value={result.memberId} label="成员 ID" />
          <Button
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
                    setPreview(undefined)
                    setPage(undefined)
                    setPicked(undefined)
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
                      setPicked(undefined)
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
                          disabled={busy || !source?.canProvision}
                          aria-pressed={person.selection === picked?.selection}
                          onClick={() => void choose(person)}
                        >
                          {person.selection === picked?.selection
                            ? "已选择"
                            : "选择"}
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
                    : picked
                      ? `已选择 ${[picked.displayName, picked.department, picked.title, picked.jobNumber, picked.employeeId].filter(Boolean).join(" · ")}`
                      : "")}
            </p>
          )}
          {error?.requestReference && (
            <RequestReference value={error.requestReference} />
          )}
          {source && !source.canProvision && <p>仅可搜索员工</p>}
          {picked && preview && (
            <>
              {preview.waiting && <p>{waitingLabel(preview.waiting)}</p>}
              {!preview.reuse && !preview.rejectCreation && (
                <p>
                  将新建成员，管理员无法将该身份绑定到指定成员。已有账号的员工可登录后自行绑定。
                </p>
              )}
              <p>
                {preview.reuse
                  ? "使用已绑定的成员"
                  : preview.username
                    ? "预计用户名：" + preview.username
                    : preview.usernameIssue
                      ? usernameIssues[preview.usernameIssue] +
                        (preview.rejectCreation ? "，无法创建" : "，将留空")
                      : "不自动分配用户名"}
              </p>
            </>
          )}
          <Button
            disabled={
              !source?.canProvision ||
              !picked ||
              busy ||
              !preview ||
              preview.rejectCreation
            }
            onClick={() => void provision()}
          >
            确认添加
          </Button>
        </>
      )}
    </DialogContent>
  )
}

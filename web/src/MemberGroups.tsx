import { useEffect, useRef, useState } from "react"
import { Plus } from "lucide-react"
import {
  DirectoryResults,
  DirectoryState,
  RecordIdentifier,
} from "@/components/directory"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Link, navigate } from "@/navigation"
import { routeURL } from "@/routes"
import { RemovalReview } from "@/RemovalReview"

type Entry = { protocol?: string; id: string; displayName: string }
type Page<T> = { items: T[]; nextAfter?: string }
type Group = Entry & {
  description: string
  memberCount: number
  applications?: (Entry & {
    admission: boolean
    visibility: boolean
    apiScopes?: {
      resourceId: string
      displayName: string
      scope: string
      losingMembers: number
    }[]
  })[]
  applicationImpact?: string
  revision: number
}
export type GroupDirectory = Page<Group> | (Group & { members: Page<Entry> })
type Request = <T>(path: string, init?: RequestInit) => Promise<T>
type Panel = "create" | "edit" | "delete" | "add" | "batch" | Entry

function isGroup(entry: Entry): entry is Group {
  return "memberCount" in entry
}

function Identifier({ id }: { id: string }) {
  return (
    <div className="font-mono text-xs break-all text-muted-foreground">
      {id}
    </div>
  )
}

function Search({
  placeholder,
  value = "",
  submit,
  pending,
}: {
  placeholder: string
  value?: string
  submit: (q: string) => void
  pending?: boolean
}) {
  return (
    <form
      className="flex min-w-0 gap-2"
      onSubmit={(event) => {
        event.preventDefault()
        submit(String(new FormData(event.currentTarget).get("q")).trim())
      }}
    >
      <Input
        name="q"
        aria-label={placeholder}
        placeholder={placeholder}
        type="search"
        maxLength={128}
        defaultValue={value}
        className="sm:w-72"
      />
      <Button type="submit" variant="outline" disabled={pending}>
        搜索
      </Button>
    </form>
  )
}

function RosterPicker<T extends Entry>({
  base,
  request,
  pending,
  groupOrg,
  historyMember,
  version = 0,
  selected,
  action,
  select,
}: {
  base: string
  request: Request
  pending: boolean
  groupOrg?: string
  historyMember?: string
  version?: number
  selected?: ReadonlyMap<string, Entry>
  action: string
  select: (entry: T) => void
}) {
  const [query, setQuery] = useState({ q: "", after: "" })
  const [result, setResult] = useState<{ version: number; page: Page<T> }>()
  const page = result?.version === version ? result.page : undefined
  const [failure, setFailure] = useState("")
  useEffect(() => {
    const controller = new AbortController()
    request<Page<T>>(`${base}?${new URLSearchParams(query)}`, {
      signal: controller.signal,
    })
      .then((data) => {
        if (!controller.signal.aborted) setResult({ version, page: data })
      })
      .catch((error) => {
        if (!controller.signal.aborted) setFailure(error.message)
      })
    return () => controller.abort()
  }, [base, request, query, version])
  function search(q: string, after = "") {
    setFailure("")
    setResult(undefined)
    setQuery({ q, after })
  }
  return (
    <>
      <Search
        placeholder={groupOrg ? "组名称或 ID" : "成员名称或 ID"}
        pending={pending}
        submit={(q) => search(q)}
      />
      <div className="h-64 overflow-auto rounded-md border">
        {failure ? (
          <p className="p-3 text-sm text-destructive" role="alert">
            {failure}
          </p>
        ) : !page ? (
          <p className="p-3 text-sm" role="status">
            正在加载…
          </p>
        ) : !page.items.length ? (
          <p className="p-3 text-sm" role="status">
            {groupOrg ? "没有匹配的成员组" : "没有匹配的成员"}
          </p>
        ) : (
          page.items.map((entry) => {
            return (
              <div
                key={entry.id}
                className="flex items-center justify-between gap-2 border-b p-3 text-sm last:border-0"
              >
                <div className="min-w-0 break-all">
                  {groupOrg ? (
                    <a
                      className="font-medium underline"
                      target="_blank"
                      rel="noopener"
                      href={routeURL({
                        view: "groups",
                        org: groupOrg,
                        group: entry.id,
                      })}
                    >
                      {entry.displayName}
                    </a>
                  ) : (
                    entry.displayName
                  )}
                  <Identifier id={entry.id} />
                  {groupOrg && historyMember && (
                    <Link
                      className="text-xs text-primary hover:underline"
                      href={routeURL({
                        view: "events",
                        org: groupOrg,
                        group: entry.id,
                        target: historyMember,
                        action: "group.member",
                      })}
                    >
                      变更记录
                    </Link>
                  )}
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={
                    pending ||
                    (selected?.size === 50 && !selected.has(entry.id))
                  }
                  aria-pressed={selected?.has(entry.id)}
                  onClick={() => select(entry)}
                >
                  {selected?.has(entry.id) ? "取消选择" : action}
                </Button>
              </div>
            )
          })
        )}
      </div>
      <div className="flex justify-end gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={pending || !query.after}
          onClick={() => search(query.q)}
        >
          第一页
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={pending || !page?.nextAfter}
          onClick={() => search(query.q, page?.nextAfter)}
        >
          下一页
        </Button>
      </div>
    </>
  )
}

export function Memberships({
  org,
  organizationName,
  member,
  request,
  csrf,
}: {
  org: string
  organizationName: string
  member: Entry
  request: Request
  csrf: string
}) {
  const [open, setOpen] = useState(false)
  const [adding, setAdding] = useState(false)
  const [transferring, setTransferring] = useState(false)
  const [removal, setRemoval] = useState<Group>()
  const [pending, setPending] = useState(false)
  const [message, setMessage] = useState("")
  const [error, setError] = useState("")
  const [version, setVersion] = useState(0)
  const base = `/api/organizations/${org}`
  const memberships = `${base}/members/${member.id}/groups`

  function show(candidates: boolean, transfer = false) {
    setTransferring(transfer)
    setAdding(candidates)
    setRemoval(undefined)
    setError("")
    setMessage("")
  }
  function save(group: Group, removalReview?: string) {
    return submit(
      `${base}/groups/${group.id}/members/${member.id}`,
      adding ? "PUT" : "DELETE",
      { revision: group.revision, removalReview },
      `已${adding ? "加入" : "移出"}「${group.displayName}」`
    )
  }
  async function submit(
    path: string,
    method: string,
    body: object,
    success: string
  ) {
    if (pending) return
    setPending(true)
    setError("")
    setMessage("")
    try {
      await request(path, {
        method,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(body),
      })
      setMessage(success)
    } catch (e) {
      setError(e instanceof Error ? e.message : "操作未完成，请重新核对。")
    } finally {
      setTransferring(false)
      setRemoval(undefined)
      setVersion((v) => v + 1)
      setPending(false)
    }
  }
  return (
    <>
      <Button
        variant="outline"
        onClick={() => {
          show(false)
          setOpen(true)
        }}
      >
        所属成员组
      </Button>
      <Dialog
        open={open}
        onOpenChange={(value) => {
          if (!pending) setOpen(value)
        }}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="break-all">
              {transferring
                ? "调动成员组"
                : adding
                  ? "加入成员组"
                  : "所属成员组"}{" "}
              · {member.displayName}
            </DialogTitle>
            <div className="text-sm break-all text-muted-foreground">
              {organizationName}
              <Identifier id={member.id} />
            </div>
          </DialogHeader>
          {transferring ? (
            <BatchRoster
              path={memberships}
              transfer={{ org, member }}
              request={request}
              csrf={csrf}
              pending={pending}
              save={(body) =>
                submit(memberships, "PATCH", body, "已更新所属成员组")
              }
            />
          ) : (
            <RosterPicker<Group>
              key={String(adding)}
              version={version}
              base={memberships + (adding ? "/candidates" : "")}
              groupOrg={org}
              historyMember={adding ? undefined : member.id}
              request={request}
              pending={pending || !!removal}
              action={adding ? "加入" : "移出"}
              select={adding ? save : setRemoval}
            />
          )}
          <div className="min-h-6 text-sm break-all">
            {removal && (
              <>
                确认移出「{removal.displayName}」？
                <Identifier id={removal.id} />
              </>
            )}
            <div role="status">{message}</div>
            <div role="alert" className="text-destructive">
              {error}
            </div>
          </div>
          {removal && (
            <RemovalReview
              path={base + "/groups/" + removal.id}
              revision={removal.revision}
              members={[member]}
              request={request}
              csrf={csrf}
              pending={pending}
              confirm={(review) => save(removal, review)}
            />
          )}
          <DialogFooter>
            {transferring ? (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() => show(false)}
              >
                取消
              </Button>
            ) : removal ? (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() => setRemoval(undefined)}
              >
                取消
              </Button>
            ) : (
              <>
                {!adding && (
                  <Button
                    variant="outline"
                    disabled={pending}
                    nativeButton={false}
                    render={
                      <Link
                        href={routeURL({
                          view: "events",
                          org,
                          target: member.id,
                          action: "group.member",
                        })}
                      />
                    }
                  >
                    全部组变更
                  </Button>
                )}
                {!adding && (
                  <Button
                    variant="outline"
                    disabled={pending}
                    onClick={() => show(false, true)}
                  >
                    调动成员组
                  </Button>
                )}
                <Button disabled={pending} onClick={() => show(!adding)}>
                  {adding ? "查看已加入的组" : "加入成员组"}
                </Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

function BatchRoster({
  path,
  revision,
  transfer,
  csrf,
  request,
  pending,
  save,
}: {
  path: string
  revision?: number
  transfer?: { org: string; member: Entry }
  csrf: string
  request: Request
  pending: boolean
  save: (body: object) => void
}) {
  const [mode, setMode] = useState<"add" | "remove" | "review">("add")
  const [choices, setChoices] = useState(
    new Map<string, Entry & { add: boolean }>()
  )
  const rows = Array.from(choices.values())
  function reference(row: Entry) {
    return isGroup(row) ? { id: row.id, revision: row.revision } : row.id
  }
  const add = rows.filter((row) => row.add).map(reference)
  const remove = rows.filter((row) => !row.add).map(reference)
  function toggle(entry: Entry) {
    const next = new Map(choices)
    if (!next.delete(entry.id))
      next.set(entry.id, { ...entry, add: mode === "add" })
    setChoices(next)
  }
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        {(["add", "remove", "review"] as const).map((value) => (
          <Button
            key={value}
            size="sm"
            disabled={pending}
            aria-pressed={mode === value}
            variant={value === mode ? "default" : "outline"}
            onClick={() => setMode(value)}
          >
            {
              {
                add: "选择加入",
                remove: "选择移出",
                review: `核对（${choices.size}/50）`,
              }[value]
            }
          </Button>
        ))}
      </div>
      {mode !== "review" ? (
        <RosterPicker
          key={mode}
          groupOrg={transfer?.org}
          base={
            path + (mode === "add" ? "/candidates" : transfer ? "" : "/members")
          }
          request={request}
          pending={pending}
          selected={choices}
          action="选择"
          select={toggle}
        />
      ) : (
        <>
          <div className="h-64 overflow-auto rounded-md border">
            {!rows.length && (
              <p className="p-3 text-sm">
                {transfer ? "尚未选择成员组" : "尚未选择成员"}
              </p>
            )}
            {rows.map((entry) => (
              <div
                key={entry.id}
                className="flex items-center justify-between gap-2 border-b p-3 text-sm"
              >
                <div className="min-w-0 break-all">
                  <strong className={entry.add ? "" : "text-destructive"}>
                    {entry.add ? "加入" : "移出"}
                  </strong>{" "}
                  · {entry.displayName}
                  <Identifier id={entry.id} />
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => toggle(entry)}
                >
                  取消选择
                </Button>
              </div>
            ))}
          </div>
          {remove.length || (transfer && add.length) ? (
            <RemovalReview
              path={path}
              revision={revision}
              transfer={transfer && { add, remove }}
              members={
                transfer ? [transfer.member] : rows.filter((row) => !row.add)
              }
              request={request}
              csrf={csrf}
              pending={pending}
              confirm={(review) =>
                save({
                  add,
                  remove,
                  ...(transfer ? { review } : { removalReview: review }),
                })
              }
              label={
                transfer
                  ? `确认加入 ${add.length} 组，移出 ${remove.length} 组`
                  : `确认加入 ${add.length} 人，移出 ${remove.length} 人`
              }
            />
          ) : (
            <Button
              disabled={pending || !rows.length}
              onClick={() => save({ add, remove })}
            >
              {transfer ? "确认调动" : `确认加入 ${add.length} 人`}
            </Button>
          )}
        </>
      )}
    </>
  )
}

export function MemberGroups({
  org,
  directory,
  q,
  after,
  csrf,
  request,
  refresh,
}: {
  org: string
  directory: GroupDirectory
  q: string
  after: string
  csrf: string
  request: Request
  refresh: () => void
}) {
  const [panel, setPanel] = useState<Panel>()
  const [error, setError] = useState("")
  const [pending, setPending] = useState(false)
  const mutation = useRef<AbortController | undefined>(undefined)
  useEffect(() => () => mutation.current?.abort(), [])
  const list = { view: "groups" as const, org }
  const base = `/api/organizations/${encodeURIComponent(org)}`
  const group = "members" in directory ? directory : undefined
  const path = `${base}/groups` + (group ? `/${group.id}` : "")
  const page = "members" in directory ? directory.members : directory
  const title =
    panel === "create"
      ? "新建成员组"
      : panel === "edit"
        ? "编辑成员组"
        : panel === "delete"
          ? "删除成员组"
          : panel === "add"
            ? "添加成员"
            : panel === "batch"
              ? "批量调整组内成员"
              : "移出成员组"
  function open(next?: Panel) {
    setPanel(next)
    setError("")
  }
  async function save(method: string, body: object, member?: Entry) {
    if (pending) return
    const lifetime = new AbortController()
    mutation.current = lifetime
    setPending(true)
    setError("")
    try {
      const result = await request<
        Group | { deleted: true } | { group: Group }
      >(
        path +
          (member
            ? `/members/${member.id}`
            : panel === "batch"
              ? "/members"
              : ""),
        {
          method,
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ revision: group?.revision, ...body }),
          signal: lifetime.signal,
        }
      )
      if (lifetime.signal.aborted) return
      open()
      if ("deleted" in result) navigate(list, { replace: true })
      else if (!group && "id" in result) navigate({ ...list, group: result.id })
      else if (group && (member || panel === "batch") && after)
        navigate({ ...list, group: group.id })
      else refresh()
    } catch (e) {
      if (!lifetime.signal.aborted)
        setError(e instanceof Error ? e.message : "操作未完成，请重试。")
    } finally {
      setPending(false)
    }
  }
  return (
    <section
      aria-label={group ? "成员组详情" : "成员组列表"}
      className="space-y-4"
    >
      {group ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="w-full max-w-sm">
              <RecordIdentifier value={group.id} label="成员组 ID" />
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => open("edit")}>
                编辑成员组
              </Button>
              <Button
                variant="outline"
                className="text-destructive"
                onClick={() => open("delete")}
              >
                删除成员组
              </Button>
            </div>
          </div>
          {group.description && (
            <p className="text-sm break-all">{group.description}</p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="mr-auto">组内成员（{group.memberCount}）</h2>
            <Button
              variant="outline"
              nativeButton={false}
              render={
                <Link
                  href={routeURL({ view: "events", org, group: group.id })}
                />
              }
            >
              操作记录
            </Button>
            <Button variant="outline" onClick={() => open("batch")}>
              批量调整
            </Button>
            <Button onClick={() => open("add")}>
              <Plus data-icon="inline-start" />
              添加成员
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap justify-between gap-2">
          <Search
            placeholder="成员组名称或 ID"
            value={q}
            submit={(q) => navigate({ ...list, q })}
          />
          <Button onClick={() => open("create")}>
            <Plus data-icon="inline-start" />
            新建成员组
          </Button>
        </div>
      )}
      <div className="overflow-hidden rounded-md border">
        <DirectoryResults
          count={page.items.length}
          empty={
            <DirectoryState
              kind={q || after ? "filtered" : "empty"}
              title={
                after
                  ? "没有更多记录"
                  : group
                    ? "组内暂无成员"
                    : q
                      ? "没有匹配的成员组"
                      : "尚未创建成员组"
              }
            />
          }
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{group ? "成员" : "成员组"}</TableHead>
                {!group && <TableHead>描述</TableHead>}
                <TableHead className="text-right">
                  {group ? "操作" : "成员数"}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {page.items.map((entry) => (
                <TableRow key={entry.id}>
                  <TableCell>
                    <Link
                      className="block max-w-sm font-medium break-all whitespace-normal hover:underline"
                      href={routeURL(
                        group
                          ? { view: "members", org, member: entry.id }
                          : { ...list, group: entry.id }
                      )}
                    >
                      {entry.displayName}
                    </Link>
                    <Identifier id={entry.id} />
                  </TableCell>
                  {isGroup(entry) ? (
                    <>
                      <TableCell
                        className="max-w-xs truncate"
                        title={entry.description}
                      >
                        {entry.description || "—"}
                      </TableCell>
                      <TableCell className="text-right">
                        {entry.memberCount}
                      </TableCell>
                    </>
                  ) : (
                    <TableCell className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => open(entry)}
                      >
                        移出
                      </Button>
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DirectoryResults>
      </div>
      {(after || page.nextAfter) && (
        <div className="flex justify-end gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={!after}
            onClick={() => navigate({ ...list, group: group?.id, q })}
          >
            第一页
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={!page.nextAfter}
            onClick={() =>
              navigate({ ...list, group: group?.id, q, after: page.nextAfter })
            }
          >
            下一页
          </Button>
        </div>
      )}
      <Dialog
        open={!!panel}
        onOpenChange={(show) => {
          if (!show && !pending) open()
        }}
      >
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
          </DialogHeader>
          {group && (
            <div className="text-sm break-all">
              {group.displayName}
              <Identifier id={group.id} />
            </div>
          )}
          {panel === "create" || panel === "edit" ? (
            <form
              id="group-fields"
              onSubmit={(event) => {
                event.preventDefault()
                const fields = new FormData(event.currentTarget)
                void save(group ? "PUT" : "POST", {
                  displayName: String(fields.get("displayName")).trim(),
                  description: String(fields.get("description")).trim(),
                })
              }}
            >
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="group-name">显示名称</FieldLabel>
                  <Input
                    id="group-name"
                    name="displayName"
                    required
                    maxLength={128}
                    defaultValue={group?.displayName}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="group-description">
                    描述（可选）
                  </FieldLabel>
                  <Input
                    id="group-description"
                    name="description"
                    maxLength={512}
                    defaultValue={group?.description}
                  />
                </Field>
              </FieldGroup>
            </form>
          ) : panel === "batch" && group ? (
            <BatchRoster
              path={path}
              revision={group.revision}
              csrf={csrf}
              request={request}
              pending={pending}
              save={(body) => save("PATCH", body)}
            />
          ) : panel === "add" && group ? (
            <RosterPicker
              base={path + "/candidates"}
              request={request}
              pending={pending}
              action="加入"
              select={(entry) => save("PUT", {}, entry)}
            />
          ) : panel === "delete" && group ? (
            <div className="space-y-2 text-sm">
              {group.applications?.length ? (
                <>
                  <p>
                    以下应用将移除此组。
                    {group.applications.some((app) => app.admission) &&
                      "失去最后一条准入途径的成员将无法再登录相应应用。"}
                    {group.applications.some(
                      (app) => app.protocol === "saml"
                    ) && "已有 SAML 应用会话由应用管理。"}
                    {group.applications.some((app) => app.visibility) &&
                      "下次查询时，应用将不再收到此组 ID。"}
                  </p>
                  <ul className="max-h-44 space-y-2 overflow-auto">
                    {group.applications.map((app) => (
                      <li key={app.id} className="break-all">
                        {app.protocol?.toUpperCase()} {app.displayName} ·{" "}
                        {[
                          app.admission && "登录准入",
                          app.visibility && "分组披露",
                          app.apiScopes?.length && "API 权限",
                        ]
                          .filter(Boolean)
                          .join("、")}
                        <Identifier id={app.id} />
                        {app.apiScopes?.map((item) => (
                          <div key={item.resourceId + "/" + item.scope}>
                            {item.displayName} · {item.scope} ·{" "}
                            {item.losingMembers} 人失去最后一条授权途径
                            <Identifier id={item.resourceId} />
                          </div>
                        ))}
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p>没有受影响的应用。</p>
              )}
              <p>
                将永久删除此组及 {group.memberCount}{" "}
                条组内成员关系。成员及其在其他组中的关系将保留。
              </p>
            </div>
          ) : (
            typeof panel === "object" &&
            group && (
              <div className="text-sm break-all">
                确认移出成员「{panel.displayName}」？
                <Identifier id={panel.id} />
                <RemovalReview
                  path={path}
                  revision={group.revision}
                  members={[panel]}
                  request={request}
                  csrf={csrf}
                  pending={pending}
                  confirm={(removalReview) =>
                    save("DELETE", { removalReview }, panel)
                  }
                />
              </div>
            )
          )}
          <div role="alert" className="min-h-5 text-sm text-destructive">
            {error}
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={pending} onClick={() => open()}>
              取消
            </Button>
            {(panel === "create" || panel === "edit") && (
              <Button type="submit" form="group-fields" disabled={pending}>
                保存
              </Button>
            )}
            {panel === "delete" && group && (
              <Button
                variant="destructive"
                disabled={pending}
                onClick={() =>
                  save("DELETE", {
                    memberCount: group.memberCount,
                    applicationImpact: group.applicationImpact,
                  })
                }
              >
                确认删除
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  )
}

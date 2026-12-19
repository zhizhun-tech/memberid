import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"

type Group = { id: string; displayName: string }
type Visibility = {
  revision: number
  activationId: string
  groups: Group[]
  groupDirectoryRead: boolean
  groupDirectoryAvailable: boolean
}
type Page = { items: Group[]; nextAfter?: string }
type Props = {
  base: string
  clientId: string
  csrf: string
  request: <T>(path: string, init?: RequestInit) => Promise<T>
}

const limit = 500

export function GroupVisibility({ base, clientId, csrf, request }: Props) {
  const path = base + "/oidc-applications/" + clientId + "/group-visibility"
  const [saved, setSaved] = useState<Visibility>()
  const [selected, setSelected] = useState<Group[]>([])
  const [query, setQuery] = useState("")
  const [page, setPage] = useState<Page>()
  const [pending, setPending] = useState(false)
  const [message, setMessage] = useState("")
  const [error, setError] = useState("")
  function accept(value: Visibility) {
    setSaved(value)
    setSelected(value.groups)
  }
  useEffect(() => {
    const controller = new AbortController()
    request<Visibility>(path, { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) accept(value)
      })
      .catch((err: Error) => {
        if (!controller.signal.aborted) setError(err.message)
      })
    return () => controller.abort()
  }, [path, request])
  async function run(action: () => Promise<void>) {
    if (pending) return
    setPending(true)
    setMessage("")
    setError("")
    try {
      await action()
    } catch (err) {
      setError(err instanceof Error ? err.message : "请求未完成，请重试。")
    } finally {
      setPending(false)
    }
  }
  const ids = new Set(selected.map((g) => g.id))
  const dirty =
    saved &&
    (saved.groups.length !== ids.size ||
      saved.groups.some((g) => !ids.has(g.id)))
  function save() {
    if (!saved || !dirty) return
    void run(async () => {
      accept(
        await request<Visibility>(path, {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({
            revision: saved.revision,
            activationId: saved.activationId,
            groupIds: Array.from(ids),
          }),
        })
      )
      setMessage("已保存可见成员组。")
    })
  }
  function setDirectoryRead(enabled: boolean) {
    if (!saved) return
    void run(async () => {
      const { groupDirectoryRead } = await request<{
        groupDirectoryRead: boolean
      }>(
        base + "/application-identities/" + clientId + "/group-directory-read",
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ enabled }),
        }
      )
      setSaved({ ...saved, groupDirectoryRead })
      setMessage(
        groupDirectoryRead ? "已授予组目录只读权限。" : "已撤销组目录只读权限。"
      )
    })
  }
  function find(after = "") {
    const params = new URLSearchParams({ q: query.trim(), after })
    void run(async () =>
      setPage(await request<Page>(base + "/groups?" + params))
    )
  }
  function row(group: Group, remove: boolean) {
    return (
      <li key={group.id} className="flex items-center gap-2 py-2">
        <div className="min-w-0 break-all">
          {group.displayName}
          <div className="font-mono text-xs text-muted-foreground">
            {group.id}
          </div>
        </div>
        <Button
          className="ml-auto"
          variant={remove ? "ghost" : "outline"}
          size="sm"
          disabled={
            pending || (!remove && (ids.has(group.id) || ids.size >= limit))
          }
          onClick={() => {
            setSelected(
              remove
                ? selected.filter((g) => g.id !== group.id)
                : [...selected, group]
            )
            setMessage("")
            setError("")
          }}
        >
          {remove ? "移除" : ids.has(group.id) ? "已选择" : "选择"}
        </Button>
      </li>
    )
  }
  return (
    <section
      className="my-5 grid gap-3 border-t pt-4 text-sm"
      aria-label="应用可见成员组"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="font-medium">应用可见成员组</h3>
        {saved && (
          <span className="text-muted-foreground">
            {selected.length} / {limit}
          </span>
        )}
        <Button className="ml-auto" disabled={pending || !dirty} onClick={save}>
          保存可见范围
        </Button>
      </div>
      <div
        role="status"
        className={
          error ? "min-h-6 text-destructive" : "min-h-6 text-muted-foreground"
        }
      >
        {error ||
          message ||
          (!saved
            ? "正在读取可见范围…"
            : ids.size === limit && dirty
              ? "已达上限，请先移除成员组再添加。"
              : dirty
                ? "保存后，可见范围将在下次查询时生效。"
                : ids.size === 0
                  ? "不披露任何成员组。"
                  : "")}
      </div>
      {saved && (
        <>
          {(saved.groupDirectoryAvailable || saved.groupDirectoryRead) && (
            <div className="grid gap-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  组目录只读权限 ·{" "}
                  {saved.groupDirectoryRead ? "已授予" : "未授予"}
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={pending || (!saved.groupDirectoryRead && dirty)}
                  onClick={() => setDirectoryRead(!saved.groupDirectoryRead)}
                >
                  {saved.groupDirectoryRead
                    ? "撤销组目录读取权限"
                    : "授予组目录读取权限"}
                </Button>
              </div>
              <p>
                授权后，应用可读取当前和以后选中的所有组的 ID
                和名称，包括空组和登录成员未加入的组。应用无法通过此权限读取成员名单。
              </p>
            </div>
          )}
          {ids.size > 0 && (
            <ul
              className="max-h-56 divide-y overflow-auto"
              aria-label="已选可见成员组"
            >
              {selected.map((group) => row(group, true))}
            </ul>
          )}
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              find()
            }}
          >
            <Input
              type="search"
              maxLength={128}
              placeholder="成员组名称或 ID"
              aria-label="查找可见成员组"
              readOnly={pending}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value)
                setPage(undefined)
              }}
            />
            <Button type="submit" variant="outline" disabled={pending}>
              查找成员组
            </Button>
          </form>
          {page && (
            <>
              <ul
                className="max-h-56 divide-y overflow-auto"
                aria-label="成员组搜索结果"
              >
                {page.items.map((group) => row(group, false))}
              </ul>
              {page.items.length === 0 && <p>没有匹配的成员组。</p>}
              {page.nextAfter && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => find(page.nextAfter)}
                >
                  下一页
                </Button>
              )}
            </>
          )}
        </>
      )}
    </section>
  )
}

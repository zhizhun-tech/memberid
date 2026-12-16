import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"

type Entry = { id: string; displayName: string }
type Kind = "members" | "groups"
type Page = { items: Entry[]; nextAfter?: string }
type Policy = {
  mode: "all" | "selected"
  revision: number
  activationId: string
  members: Entry[]
  groups: Entry[]
}
type Match = { mode: Policy["mode"]; direct: boolean; groups: Entry[] }
type Props = {
  collection: "oidc-applications" | "saml-service-providers"
  base: string
  clientId: string
  csrf: string
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  refresh: () => void
}

const kinds = { members: "成员", groups: "成员组" }

function name(entry: Entry) {
  return (
    <div className="min-w-0 break-all">
      {entry.displayName}
      <div className="font-mono text-xs text-muted-foreground">{entry.id}</div>
    </div>
  )
}

export function ApplicationAdmission({
  collection,
  base,
  clientId,
  csrf,
  request,
  refresh,
}: Props) {
  const path = base + "/" + collection + "/" + clientId + "/member-admission"
  const [policy, setPolicy] = useState<Policy>()
  const [dirty, setDirty] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const [saved, setSaved] = useState(false)
  const [kind, setKind] = useState<Kind>("members")
  const [page, setPage] = useState<Page>()
  const [search, setSearch] = useState("")
  const [match, setMatch] = useState<{ entry: Entry; result: Match }>()
  useEffect(() => {
    const controller = new AbortController()
    request<Policy>(path, { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) setPolicy(value)
      })
      .catch((err: Error) => {
        if (!controller.signal.aborted) setError(err.message)
      })
    return () => controller.abort()
  }, [path, request])

  async function run(action: () => Promise<void>) {
    if (pending) return
    setPending(true)
    setError("")
    setSaved(false)
    try {
      await action()
    } catch (err) {
      setError(err instanceof Error ? err.message : "请求未完成，请重试。")
    } finally {
      setPending(false)
    }
  }
  function change(next: Policy) {
    setPolicy(next)
    setDirty(true)
    setMatch(undefined)
    setError("")
    setSaved(false)
  }
  function find(after = "") {
    void run(async () => {
      const params = new URLSearchParams({ q: search.trim(), after })
      setPage(await request<Page>(base + "/" + kind + "?" + params))
    })
  }
  if (!policy)
    return (
      <div role="status" className="min-h-6 text-sm">
        {error || "正在读取登录成员范围…"}
      </div>
    )
  const selected = policy.mode === "selected"
  const count = policy.members.length + policy.groups.length
  function save(value: Policy) {
    void run(async () => {
      const next = await request<Policy>(path, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({
          revision: value.revision,
          activationId: value.activationId,
          mode: value.mode,
          memberIds: selected ? value.members.map((m) => m.id) : [],
          groupIds: selected ? value.groups.map((g) => g.id) : [],
        }),
      })
      setPolicy(next)
      setDirty(false)
      setSaved(true)
      setMatch(undefined)
      refresh()
    })
  }
  return (
    <section
      aria-label="登录成员范围"
      className="my-5 grid gap-3 border-t pt-4 text-sm"
    >
      <label htmlFor="admission-mode" className="font-medium">
        登录成员范围
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <select
          id="admission-mode"
          className="h-8 rounded-lg border border-input bg-background px-2.5"
          disabled={pending}
          value={policy.mode}
          onChange={(e) =>
            change({
              ...policy,
              mode: e.target.value === "selected" ? "selected" : "all",
            })
          }
        >
          <option value="all">所有符合条件的成员</option>
          <option value="selected">所选成员或成员组</option>
        </select>
        <Button disabled={pending || !dirty} onClick={() => save(policy)}>
          保存范围
        </Button>
      </div>
      <div
        role="status"
        className={error ? "min-h-5 text-destructive" : "min-h-5"}
      >
        {error ||
          (saved
            ? "已保存登录成员范围。"
            : dirty
              ? selected
                ? collection === "saml-service-providers"
                  ? "保存后，失去登录资格的成员将无法获取新断言。已有应用会话由应用管理。"
                  : "保存后，失去登录资格的成员将立即失去相关授权。"
                : "保存后将清空所选名单，允许所有符合条件的成员登录。"
              : "")}
      </div>
      {selected && (
        <>
          {!count && (
            <p className="text-destructive">名单为空，无人可以登录此应用。</p>
          )}
          <ul className="max-h-60 divide-y overflow-auto">
            {(["members", "groups"] as const).flatMap((type) =>
              policy[type].map((entry) => (
                <li
                  key={type + entry.id}
                  className="flex items-center gap-2 py-2"
                >
                  <span className="shrink-0 text-muted-foreground">
                    {kinds[type]}
                  </span>
                  {name(entry)}
                  <Button
                    className="ml-auto"
                    size="sm"
                    variant="ghost"
                    disabled={pending}
                    onClick={() =>
                      change({
                        ...policy,
                        [type]: policy[type].filter((x) => x.id !== entry.id),
                      })
                    }
                  >
                    移除
                  </Button>
                </li>
              ))
            )}
          </ul>
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              find()
            }}
          >
            <select
              className="h-8 rounded-lg border border-input bg-background px-2"
              aria-label="查找类型"
              disabled={pending}
              value={kind}
              onChange={(e) => {
                setKind(e.target.value === "groups" ? "groups" : "members")
                setPage(undefined)
                setMatch(undefined)
                setSearch("")
              }}
            >
              <option value="members">成员</option>
              <option value="groups">成员组</option>
            </select>
            <Input
              aria-label={"查找" + kinds[kind]}
              placeholder="名称或 ID"
              type="search"
              maxLength={128}
              readOnly={pending}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setPage(undefined)
                setMatch(undefined)
              }}
            />
            <Button type="submit" variant="outline" disabled={pending}>
              查找
            </Button>
          </form>
          {match && (
            <div className="space-y-1 rounded-lg bg-muted p-3" role="status">
              <p className="font-medium">已保存的准入途径</p>
              {name(match.entry)}
              {match.result.mode === "all" ? (
                "所有符合条件的成员"
              ) : (
                <>
                  {match.result.direct && <p>直接选中</p>}
                  {match.result.groups.map((g) => (
                    <div key={g.id}>通过成员组 {name(g)}</div>
                  ))}
                  {!match.result.direct && !match.result.groups.length && (
                    <p>未匹配任何准入途径</p>
                  )}
                </>
              )}
            </div>
          )}
          {page && (
            <>
              {!page.items.length && <p>没有找到匹配的{kinds[kind]}。</p>}
              <ul className="max-h-64 divide-y overflow-auto">
                {page.items.map((entry) => {
                  const included = policy[kind].some((x) => x.id === entry.id)
                  return (
                    <li
                      className="flex flex-wrap items-center justify-between gap-2 py-2"
                      key={entry.id}
                    >
                      {name(entry)}
                      <div className="flex gap-1">
                        {kind === "members" && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={pending}
                            onClick={() =>
                              run(async () => {
                                const result = await request<Match>(
                                  path + "/members/" + entry.id
                                )
                                setMatch({ entry, result })
                              })
                            }
                          >
                            查看准入途径
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={pending || included}
                          onClick={() =>
                            change({
                              ...policy,
                              [kind]: [...policy[kind], entry],
                            })
                          }
                        >
                          {included ? "已选择" : "选择"}
                        </Button>
                      </div>
                    </li>
                  )
                })}
              </ul>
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

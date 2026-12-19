import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RequestError } from "@/request-error"
import type { AccessReview } from "./APIAccess"
import {
  decisionChanges,
  selectionChanges,
  updateSelections,
  type Decision,
  type ScopeSelection,
} from "./api-decisions"

type Entry = { id: string; displayName: string; blockSources?: string[] }
type Page = { items: Entry[]; nextAfter?: string }
type Match = Pick<ScopeSelection, "mode" | "scope" | "groupIds"> & {
  direct: boolean
  eligible: boolean
}
type Preview = {
  blocked: boolean
  admitted: boolean
  before: Match[]
  after: Match[]
}
type Props = {
  base: string
  review: AccessReview
  decisions: Decision[]
  decision: Decision
  change: (next: Decision) => void
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  csrf: string
  disabled: boolean
  incomplete: boolean
}

const types = { memberIds: "成员", groupIds: "成员组" }
const selectStyle = "h-8 rounded-lg border border-input bg-background px-2"

export function APIScopeSelections({
  base,
  review,
  decisions,
  decision,
  change,
  request,
  csrf,
  disabled,
  incomplete,
}: Props) {
  const [names, setNames] = useState(review.selectionNames ?? {})
  const [checked, setChecked] = useState<string[]>([])
  const [kind, setKind] = useState<keyof typeof types>("memberIds")
  const [search, setSearch] = useState("")
  const [page, setPage] = useState<Page>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const [preview, setPreview] = useState<{
    entry: Entry
    result: Preview
    draft: Decision[]
  }>()
  const original =
    review.decisions.find((d) => d.authority === "consumer")?.selections ?? []
  const targets = decision.scopes.filter((s) => checked.includes(s))
  const changes = selectionChanges(original, decision.selections)
  function name(id: string) {
    return `${names[id]}（${id}）`
  }
  function describe(s?: ScopeSelection) {
    if (!s) return "未批准"
    if (s.mode === "all") return "全部符合条件的成员"
    return (
      [
        ...s.memberIds.map((id) => "成员 " + name(id)),
        ...s.groupIds.map((id) => "组 " + name(id)),
      ].join("、") || "无人"
    )
  }
  function paths(match?: Match) {
    if (!match) return "未批准"
    const sources = [
      match.mode === "all" && "全部符合条件的成员",
      match.direct && "直接选中",
      ...match.groupIds.map((id) => "组 " + name(id)),
    ]
      .filter(Boolean)
      .join("、")
    return match.eligible
      ? sources
      : sources
        ? "不符合（" + sources + "）"
        : "不符合"
  }
  async function run(action: () => Promise<void>) {
    setPending(true)
    setError("")
    try {
      await action()
    } catch (e) {
      setError(
        e instanceof RequestError && e.status === 409
          ? "审批内容已变更，请返回重新查询。"
          : e instanceof Error
            ? e.message
            : "查询失败，请重试。"
      )
    } finally {
      setPending(false)
    }
  }
  function find(after = "") {
    void run(async () => {
      const params = new URLSearchParams({ q: search.trim(), after })
      const collection = kind === "memberIds" ? "members" : "groups"
      setPage(await request<Page>(base + "/" + collection + "?" + params))
    })
  }
  function check(entry: Entry) {
    setPreview(undefined)
    void run(async () => {
      const result = await request<Preview>(
        `${base}/api-access/${review.clientId}/${review.resourceId}/preview/${entry.id}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({
            expectedReview: review.review,
            decisions: decisionChanges(review.decisions, decisions),
          }),
        }
      )
      setPreview({ entry, result, draft: decisions })
    })
  }
  function mode(scopes: string[], value: string) {
    change(
      updateSelections(decision, scopes, (prior) => ({
        mode: value === "all" ? "all" : "selected",
        memberIds: value === "all" ? [] : (prior?.memberIds ?? []),
        groupIds: value === "all" ? [] : (prior?.groupIds ?? []),
      }))
    )
  }
  function add(entry: Entry) {
    setNames({ ...names, [entry.id]: entry.displayName })
    change(
      updateSelections(decision, targets, (prior) => ({
        mode: "selected",
        memberIds: prior?.memberIds ?? [],
        groupIds: prior?.groupIds ?? [],
        [kind]: [...new Set([...(prior?.[kind] ?? []), entry.id])].sort(),
      }))
    )
  }
  const scopes = [
    ...new Set([...original.map((s) => s.scope), ...decision.scopes]),
  ]
  if (!scopes.length) return null
  return (
    <fieldset
      disabled={disabled}
      className="grid min-w-0 gap-3 border-t pt-4 text-sm wrap-anywhere"
    >
      <legend className="font-medium">各权限的成员范围</legend>
      {decision.scopes.map((scope) => {
        const s = decision.selections?.find((d) => d.scope === scope)
        return (
          <div key={scope} className="grid gap-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <FieldLabel>
                <Checkbox
                  aria-label={"批量设置 " + scope}
                  checked={targets.includes(scope)}
                  onCheckedChange={(v) =>
                    setChecked(
                      v
                        ? [...targets, scope]
                        : targets.filter((n) => n !== scope)
                    )
                  }
                />
                {scope}
              </FieldLabel>
              <select
                className={selectStyle}
                aria-label={scope + " 成员范围"}
                value={s?.mode ?? ""}
                onChange={(e) => mode([scope], e.target.value)}
              >
                <option value="" disabled>
                  请选择成员范围
                </option>
                <option value="all">全部符合条件的成员</option>
                <option value="selected">指定成员或成员组</option>
              </select>
            </div>
            {s?.mode === "selected" && (
              <>
                {!s.memberIds.length && !s.groupIds.length && (
                  <p className="text-destructive">
                    名单为空，无人可申请此权限。
                  </p>
                )}
                {(["memberIds", "groupIds"] as const).flatMap((type) =>
                  s[type].map((id) => (
                    <div
                      key={id}
                      className="flex items-center justify-between gap-2 text-xs"
                    >
                      <span>
                        {types[type]} · {name(id)}
                      </span>
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        aria-label={`从 ${scope} 移除 ${name(id)}`}
                        onClick={() =>
                          change(
                            updateSelections(decision, [scope], () => ({
                              ...s,
                              [type]: s[type].filter((x) => x !== id),
                            }))
                          )
                        }
                      >
                        移除
                      </Button>
                    </div>
                  ))
                )}
              </>
            )}
          </div>
        )
      })}
      {decision.scopes.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span>批量设置 · 已勾选 {targets.length} 项</span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!targets.length}
            onClick={() => mode(targets, "all")}
          >
            允许全体
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!targets.length}
            onClick={() => mode(targets, "selected")}
          >
            指定名单
          </Button>
        </div>
      )}
      <div className="flex items-center gap-2">
        <select
          aria-label="查找对象"
          disabled={pending}
          className={selectStyle}
          value={kind}
          onChange={(e) => {
            setKind(e.target.value === "groupIds" ? "groupIds" : "memberIds")
            setPage(undefined)
            setSearch("")
          }}
        >
          <option value="memberIds">成员</option>
          <option value="groupIds">成员组</option>
        </select>
        <Input
          type="search"
          readOnly={pending}
          aria-label={"查找" + types[kind]}
          value={search}
          maxLength={128}
          placeholder="名称或 ID"
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) {
              e.preventDefault()
              if (!pending) find()
            }
          }}
          onChange={(e) => {
            setSearch(e.target.value)
            setPage(undefined)
          }}
        />
        <Button
          type="button"
          disabled={pending}
          variant="outline"
          onClick={() => find()}
        >
          查找
        </Button>
      </div>
      {page && (
        <div className="max-h-52 divide-y overflow-auto">
          {!page.items.length && <p>未找到匹配的{types[kind]}。</p>}
          {page.items.map((entry) => (
            <div
              key={entry.id}
              className="flex flex-wrap items-center justify-between gap-2 py-2"
            >
              <div>
                {entry.displayName}
                {entry.blockSources?.includes("externalDeparture") &&
                  " · 已离职"}
                <div className="font-mono text-xs text-muted-foreground">
                  {entry.id}
                </div>
              </div>
              <div className="flex gap-1">
                {kind === "memberIds" && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={pending || incomplete}
                    onClick={() => check(entry)}
                  >
                    预览资格
                  </Button>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={
                    entry.blockSources?.includes("externalDeparture") ||
                    !targets.length ||
                    targets.some(
                      (scope) =>
                        decision.selections?.find((s) => s.scope === scope)
                          ?.mode === "all"
                    )
                  }
                  onClick={() => add(entry)}
                >
                  加入勾选名单
                </Button>
              </div>
            </div>
          ))}
          {page.nextAfter && (
            <Button
              type="button"
              variant="outline"
              onClick={() => find(page.nextAfter)}
              disabled={pending}
            >
              下一页
            </Button>
          )}
        </div>
      )}
      <div role="status" className="min-h-5 text-destructive">
        {error}
      </div>
      {preview?.draft === decisions && (
        <div role="status" className="grid gap-1 rounded-lg bg-muted p-3">
          <strong>
            成员资格 · {preview.entry.displayName}（{preview.entry.id}）
          </strong>
          <p>
            {preview.result.blocked && "成员登录受限 · "}
            应用登录成员范围 · {preview.result.admitted ? "符合" : "不符合"}
          </p>
          {scopes.map((scope) => (
            <p key={scope}>
              {scope} ·{" "}
              {paths(preview.result.before.find((m) => m.scope === scope))} →{" "}
              {paths(preview.result.after.find((m) => m.scope === scope))}
            </p>
          ))}
        </div>
      )}
      {!incomplete && !!changes.length && (
        <div className="grid gap-1 rounded-lg border p-3">
          <strong>成员范围变更预览</strong>
          {changes.map(({ scope, before, after }) => (
            <p key={scope}>
              {scope} · {describe(before)} → {describe(after)}
            </p>
          ))}
        </div>
      )}
    </fieldset>
  )
}

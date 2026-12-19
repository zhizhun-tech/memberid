import { useState } from "react"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"

type Choice = {
  id: string
  displayName: string
  details?: string
  applications?: Choice[]
}
export type Lifecycle = {
  authority: string
  revision: number
  creationSource: string
  creationProviderId?: string
  departed: boolean
  manualBlock: boolean
  departureId?: string
  formerAdministrator: boolean
  sources: {
    bindingId: string
    providerId: string
    displayName: string
    type: string
    current: boolean
    enabled: boolean
    departed: boolean
    waiting?: string
    confirmedAt?: string
  }[]
  groups: Choice[]
  applications: Choice[]
  skippedGroups: number
  skippedApplications: number
  apiScopes?: {
    clientId: string
    clientName: string
    resourceId: string
    displayName: string
    resourceUri: string
    scope: string
    description: string
    review: string
  }[]
  skippedApiScopes?: number
}
type Change = {
  action: "assign" | "rehire" | "correct"
  authority?: string
  groupIds?: string[]
  clientIds?: string[]
  apiScopeReviews?: string[]
  confirmation?: string
}
type Review = Lifecycle & {
  confirmation: string
  admissionAfter: Choice[]
}

export function MemberLifecycle({
  state,
  readOnly,
  save,
  onComplete,
}: {
  state: Lifecycle
  readOnly: boolean
  save: (change: Change, apply: boolean) => Promise<Review>
  onComplete: () => void
}) {
  const [open, setOpen] = useState(false)
  const [authority, setAuthority] = useState(state.authority)
  const [correct, setCorrect] = useState(false)
  const [groups, setGroups] = useState<string[]>([])
  const [apps, setApps] = useState<string[]>([])
  const [scopeReviews, setScopeReviews] = useState<string[]>([])
  const [review, setReview] = useState<Review>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const current = state.sources.find((s) => s.bindingId === state.authority)
  const label = (key: string) =>
    key === "local"
      ? "MemberID 自管"
      : (state.sources.find((s) => s.bindingId === key)?.displayName ??
        "来源不可用")
  const creator =
    state.creationSource === "local"
      ? "MemberID 自管"
      : state.creationSource === "unknown"
        ? "未知"
        : (state.sources.find((s) => s.providerId === state.creationProviderId)
            ?.displayName ?? state.creationProviderId)
  const canAct = state.departed
    ? state.authority === "local" || !!current?.current
    : authority !== state.authority
  const change: Change = state.departed
    ? correct
      ? {
          action: "correct",
          groupIds: groups,
          clientIds: apps,
          apiScopeReviews: scopeReviews,
        }
      : { action: "rehire" }
    : { action: "assign", authority }
  async function submit() {
    if (pending) return
    setPending(true)
    setError("")
    try {
      const result = await save(
        { ...change, confirmation: review?.confirmation },
        !!review
      )
      if (review) {
        setOpen(false)
        onComplete()
      } else if (
        result.revision !== state.revision ||
        result.departureId !== state.departureId
      ) {
        setError("成员状态已变化，请刷新后重新预览。")
      } else setReview(result)
    } catch (err) {
      setReview(undefined)
      setError((err as Error).message)
    } finally {
      setPending(false)
    }
  }
  function checklist(
    title: string,
    choices: Choice[],
    ids: string[],
    update: (next: string[]) => void
  ) {
    return (
      <fieldset className="grid gap-2">
        <legend className="mb-2 font-medium">{title}</legend>
        {choices.length === 0 && <span>无可恢复项</span>}
        {choices.map((item) => (
          <label key={item.id} className="flex items-start gap-2 break-all">
            <input
              type="checkbox"
              disabled={pending || !!review}
              checked={ids.includes(item.id)}
              onChange={(e) =>
                update(
                  e.target.checked
                    ? [...ids, item.id]
                    : ids.filter((id) => id !== item.id)
                )
              }
            />
            <span>
              {item.displayName}
              <small className="block text-muted-foreground">
                {item.details ?? item.id}
              </small>
              {item.applications?.length ? (
                <small>
                  当前关联应用
                  {item.applications.map((app) => app.displayName).join("、")}
                </small>
              ) : null}
            </span>
          </label>
        ))}
      </fieldset>
    )
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle role="heading" aria-level={2}>
          权威身份源
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-2 break-all">
        <span>{label(state.authority)}</span>
        <span className="text-sm text-muted-foreground">
          创建来源 {creator}
        </span>
        {current?.confirmedAt && (
          <span className="text-sm">
            最近确认在职 {new Date(current.confirmedAt).toLocaleString()}
          </span>
        )}
        {state.departed ? (
          <span className="text-destructive">离职限制生效</span>
        ) : current && !current.current ? (
          <span>
            {current.enabled
              ? current.waiting === "acceptance"
                ? "等待接受邀请"
                : current.waiting === "activation"
                  ? "等待激活"
                  : "等待核实在职状态"
              : "身份源已停用"}
          </span>
        ) : null}
      </CardContent>
      {!readOnly && (
        <CardFooter>
          <Dialog
            open={open}
            onOpenChange={(next) => {
              if (pending) return
              setOpen(next)
              setAuthority(state.authority)
              setCorrect(false)
              setGroups([])
              setApps([])
              setScopeReviews([])
              setReview(undefined)
              setError("")
            }}
          >
            <DialogTrigger render={<Button variant="outline" />}>
              {state.departed ? "处理离职限制" : "更改权威身份源"}
            </DialogTrigger>
            <DialogContent className="max-h-[85dvh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle>
                  {review
                    ? "确认变更"
                    : state.departed
                      ? "处理离职限制"
                      : "更改权威身份源"}
                </DialogTitle>
                <DialogDescription>
                  {state.departed
                    ? "旧会话、授权和管理员角色不会恢复。"
                    : authority === "local"
                      ? "外部身份源确认离职时，仅停用对应的登录方式。"
                      : "所选来源确认离职时，所有登录方式将停用，并撤销分组、直接应用准入、直接授予的 API 权限和管理员角色。"}
                </DialogDescription>
              </DialogHeader>
              {state.departed ? (
                <div className="grid gap-3">
                  {!canAct && <p role="alert">需由权威身份源重新确认在职。</p>}
                  <label>
                    <input
                      type="radio"
                      checked={!correct}
                      disabled={!!review || pending}
                      onChange={() => setCorrect(false)}
                    />{" "}
                    正常复职，关闭恢复记录
                  </label>
                  {state.departureId && (
                    <label>
                      <input
                        type="radio"
                        checked={correct}
                        disabled={!!review || pending}
                        onChange={() => setCorrect(true)}
                      />{" "}
                      纠正误判，仅恢复勾选项
                    </label>
                  )}
                  {correct && (
                    <>
                      {checklist(
                        "成员组",
                        (review ?? state).groups,
                        groups,
                        setGroups
                      )}
                      {groups.length > 0 && (
                        <p>
                          恢复组成员关系后，当前按组授予的 API
                          申请资格也会生效。
                        </p>
                      )}
                      {checklist(
                        "直接应用准入",
                        (review ?? state).applications,
                        apps,
                        setApps
                      )}
                      {checklist(
                        "直接授予的 API 申请资格",
                        ((review ?? state).apiScopes ?? []).map((item) => ({
                          id: item.review,
                          displayName: `${item.clientName} → ${item.displayName} · ${item.scope}（${item.description}）`,
                          details: `${item.resourceUri} · 客户端 ${item.clientId} · API ${item.resourceId}`,
                        })),
                        scopeReviews,
                        setScopeReviews
                      )}
                      {scopeReviews.length > 0 && (
                        <p>仅恢复申请资格，成员仍需重新授权。</p>
                      )}
                      <p>
                        跳过不可恢复项 成员组 {(review ?? state).skippedGroups}{" "}
                        个，应用 {(review ?? state).skippedApplications} 个，API
                        申请资格 {(review ?? state).skippedApiScopes ?? 0} 项
                      </p>
                    </>
                  )}
                  {state.formerAdministrator && (
                    <p>如需管理员权限，请重新任命。</p>
                  )}
                </div>
              ) : (
                <fieldset className="grid gap-2" disabled={!!review || pending}>
                  <legend className="mb-2">
                    当前来源 {label(state.authority)}
                  </legend>
                  <label>
                    <input
                      type="radio"
                      checked={authority === "local"}
                      onChange={() => setAuthority("local")}
                    />{" "}
                    MemberID 自管
                  </label>
                  {state.sources.map((s) => (
                    <label key={s.bindingId} className="break-all">
                      <input
                        type="radio"
                        checked={authority === s.bindingId}
                        disabled={!s.current}
                        onChange={() => setAuthority(s.bindingId)}
                      />{" "}
                      {s.displayName}（{s.type === "feishu" ? "飞书" : "钉钉"}）
                      {s.departed
                        ? "已离职"
                        : !s.enabled
                          ? "已停用"
                          : !s.current
                            ? "待核实"
                            : ""}
                      <small className="block text-muted-foreground">
                        {s.providerId}
                      </small>
                    </label>
                  ))}
                </fieldset>
              )}
              {review && (
                <p role="status">
                  {!state.departed
                    ? "变更后由 " + label(authority) + " 管理在职状态"
                    : correct
                      ? "恢复 " +
                        groups.length +
                        " 个组、" +
                        apps.length +
                        " 项直接准入、" +
                        scopeReviews.length +
                        " 项 API 申请资格，关闭恢复记录"
                      : "仅解除离职限制，按当前应用策略准入"}
                </p>
              )}
              {review && (
                <section className="grid gap-1 text-sm">
                  <h3 className="font-medium">变更后的应用准入范围</h3>
                  {review.admissionAfter.length === 0 ? (
                    <p>无</p>
                  ) : (
                    <ul className="grid gap-1">
                      {review.admissionAfter.map((app) => (
                        <li key={app.id} className="break-all">
                          {app.displayName}
                          <small className="block text-muted-foreground">
                            {app.id}
                          </small>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              )}
              {state.manualBlock && <p>人工封禁将继续生效。</p>}
              <div className="form-feedback" role="alert">
                {error}
              </div>
              <DialogFooter>
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() =>
                    review ? setReview(undefined) : setOpen(false)
                  }
                >
                  {review ? "返回修改" : "取消"}
                </Button>
                <Button disabled={pending || !canAct} onClick={submit}>
                  {review ? "确认执行" : "预览影响"}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </CardFooter>
      )}
    </Card>
  )
}

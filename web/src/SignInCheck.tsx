import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Link } from "@/navigation"
import { routeURL } from "@/routes"
import { MemberGrants } from "@/MemberGrants"

const results = {
  blocked: "无法登录",
  undetermined: "暂不能确定",
  clear: "未发现阻碍",
}
const reasons: Record<string, string> = {
  organizationDisabled: "组织已停用",
  manualBlock: "成员已被手动停用",
  memberDeparted: "成员受离职限制",
  applicationDisabled: "应用已全局停用",
  organizationPolicy: "组织策略禁止登录",
  notAdmitted: "未满足成员准入规则",
  missingMapping: "缺少本组织的用户名映射",
  invalidMapping: "用户名映射无效",
  missingUsername: "未设置用户名",
  invalidUsername: "成员用户名无效",
  invalidResult: "映射后的用户名超出长度限制",
  mapped: "映射有效",
  revoked: "绑定已撤销",
  factorDisabled: "凭证已停用",
  missingPassword: "未设置密码",
  sourceDisabled: "身份源已停用或删除",
  sourceUnauthorized: "身份源未获授权",
  departed: "已确认离职或取消入职",
  acceptance: "等待接受邀请",
  activation: "等待激活",
  unverified: "缺少在职证据",
  expired: "在职确认已过期，需重新核验",
  employmentUnknown: "权威身份源尚未核实在职状态",
  methodUnknown: "可选方式仍需核验在职状态",
  disallowed: "应用不允许此方式",
  noMethod: "没有可用的登录方式",
}
const methodNames: Record<string, string> = {
  phone: "手机验证码",
  password: "密码",
  dingtalk: "钉钉",
  feishu: "飞书",
}
type Entry = { id: string; displayName: string }
type Match = { mode: "all" | "selected"; direct: boolean; groups: Entry[] }
type Report = {
  member: Entry
  application: Entry & { protocol: "saml" | "oidc" }
  checkedAt: string
  result: keyof typeof results
  owner: boolean
  blockers: string[]
  uncertain: string[]
  methods: {
    method: string
    displayName?: string
    providerId?: string
    confirmedAt?: string
    authority: boolean
    reasons: string[]
  }[]
  admission: Match
  access?: {
    visibleGroups: Entry[]
    resources: Page<Entry & { scopes: (Match & { scope: string })[] }>
  }
  username?: string
  optional?: boolean
}
type Props = {
  org: string
  request: (path: string, init: RequestInit) => Promise<unknown>
} & (
  | { member: string; application?: never }
  | { member?: never; application: string }
)
type Page<T> = { items: T[]; nextAfter?: string }
function Result({ item }: { item: Report }) {
  return (
    <Badge
      variant={
        item.result === "blocked"
          ? "destructive"
          : item.result === "clear"
            ? "secondary"
            : "outline"
      }
    >
      {results[item.result]}
    </Badge>
  )
}

export function SignInCheck({ org, member, application, request }: Props) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const [filter, setFilter] = useState("")
  const [reports, setReports] = useState<Report[]>([])
  const [members, setMembers] = useState<Entry[]>([])
  const [next, setNext] = useState("")
  const [selected, setSelected] = useState<Report>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const base = "/api/organizations/" + encodeURIComponent(org) + "/members"
  const checks = (id: string) =>
    base + "/" + encodeURIComponent(id) + "/sign-in-checks"
  async function run(action: () => Promise<void>) {
    if (pending) return
    setError("")
    setPending(true)
    try {
      await action()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setPending(false)
    }
  }
  function list(q = query, status = filter, after = "") {
    return run(async () => {
      const params = new URLSearchParams({ q: q.trim(), after })
      if (member) {
        params.set("result", status)
        const page = (await request(checks(member) + "?" + params, {
          method: "GET",
        })) as Page<Report>
        setReports((old) => (after ? [...old, ...page.items] : page.items))
        setNext(page.nextAfter ?? "")
      } else {
        const page = (await request(base + "?" + params, {
          method: "GET",
        })) as Page<Entry>
        setMembers((old) => (after ? [...old, ...page.items] : page.items))
        setNext(page.nextAfter ?? "")
      }
    })
  }
  function detail(id: string, app: string, resourceAfter = "") {
    return run(async () => {
      const params = new URLSearchParams({
        applicationId: app,
        includeAccess: "true",
      })
      if (resourceAfter) params.set("resourceAfter", resourceAfter)
      const page = (await request(checks(id) + "?" + params, {
        method: "GET",
      })) as Page<Report>
      const row = page.items[0]
      if (!row) {
        setSelected(undefined)
        setReports((old) => old.filter((r) => r.application.id !== app))
        throw new Error("本组织已无法使用该应用，请重新查询。")
      }
      setSelected(row)
      setReports((old) =>
        old
          .map((r) => (r.application.id === app ? row : r))
          .filter((r) => !filter || filter === r.result)
      )
    })
  }
  function reset() {
    setReports([])
    setMembers([])
    setNext("")
    setError("")
  }
  return (
    <>
      <Button
        type="button"
        variant="outline"
        disabled={pending}
        onClick={() => {
          reset()
          setSelected(undefined)
          setQuery("")
          setFilter("")
          setOpen(true)
          void list("", "")
        }}
      >
        {member ? "登录与权限检查" : "登录检查"}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[88dvh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>登录检查与权限来源</DialogTitle>
          </DialogHeader>
          {selected ? (
            <>
              <Details
                org={org}
                report={selected}
                request={request}
                pending={pending}
                resources={(after) =>
                  void detail(
                    selected.member.id,
                    selected.application.id,
                    after
                  )
                }
                close={() => setOpen(false)}
              />
              <div className="flex justify-between">
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => {
                    setSelected(undefined)
                    setError("")
                  }}
                >
                  返回列表
                </Button>
                <Button
                  disabled={pending}
                  onClick={() =>
                    void detail(selected.member.id, selected.application.id)
                  }
                >
                  重新检查
                </Button>
              </div>
            </>
          ) : (
            <>
              <form
                className="flex flex-wrap gap-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  void list()
                }}
              >
                <Input
                  className="min-w-44 flex-1"
                  aria-label={member ? "搜索应用" : "搜索成员"}
                  placeholder={member ? "应用名称或 ID" : "成员名称或 ID"}
                  maxLength={128}
                  value={query}
                  readOnly={pending}
                  onChange={(e) => {
                    setQuery(e.target.value)
                    reset()
                  }}
                />
                {member && (
                  <select
                    className="rounded-md border bg-background px-2 text-sm"
                    disabled={pending}
                    aria-label="检查结果"
                    value={filter}
                    onChange={(e) => {
                      reset()
                      setFilter(e.target.value)
                      void list(query, e.target.value)
                    }}
                  >
                    <option value="">全部结果</option>
                    {Object.entries(results).map(([k, label]) => (
                      <option value={k} key={k}>
                        {label}
                      </option>
                    ))}
                  </select>
                )}
                <Button disabled={pending} type="submit">
                  搜索
                </Button>
              </form>
              <div className="max-h-[50vh] divide-y overflow-auto">
                {reports.map((row) => (
                  <button
                    key={row.application.id}
                    className="flex w-full items-center justify-between gap-3 p-3 text-left text-sm hover:bg-muted"
                    disabled={pending}
                    onClick={() =>
                      void detail(row.member.id, row.application.id)
                    }
                  >
                    <span className="min-w-0 break-all">
                      <strong>{row.application.displayName}</strong> ·{" "}
                      {row.application.protocol.toUpperCase()}
                      <span className="block text-xs text-muted-foreground">
                        {row.application.id}
                      </span>
                      <span className="block">
                        {reasons[row.blockers[0] ?? row.uncertain[0]] ??
                          "有可用的登录方式"}
                      </span>
                    </span>
                    <Result item={row} />
                  </button>
                ))}
                {members.map((m) => (
                  <button
                    className="block w-full p-3 text-left text-sm break-all hover:bg-muted"
                    key={m.id}
                    disabled={pending}
                    onClick={() =>
                      application && void detail(m.id, application)
                    }
                  >
                    {m.displayName}
                    <span className="block text-xs text-muted-foreground">
                      {m.id}
                    </span>
                  </button>
                ))}
              </div>
              {next && (
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => void list(query, filter, next)}
                >
                  加载更多
                </Button>
              )}
            </>
          )}
          <p className="min-h-5 text-sm" role="status">
            {pending
              ? "检查中…"
              : error ||
                (!selected && !members.length && !reports.length
                  ? "没有匹配的记录"
                  : "")}
          </p>
        </DialogContent>
      </Dialog>
    </>
  )
}

function Details({
  org,
  report: r,
  close,
  request,
  pending,
  resources,
}: {
  org: string
  report: Report
  close: () => void
  request: Props["request"]
  pending: boolean
  resources: (after: string) => void
}) {
  const app = r.application
  const saml = app.protocol === "saml"
  const authority = r.methods.find((m) => m.authority)
  const conditions = [...r.blockers, ...r.uncertain]
  const groups = (entries: Entry[]) =>
    entries.map((g) => (
      <Link
        className="block break-all text-primary underline"
        onClick={close}
        key={g.id}
        href={routeURL({ view: "groups", org, group: g.id })}
      >
        {g.displayName} · {g.id}
      </Link>
    ))
  const source = (match: Match) =>
    match.mode === "all" ? (
      "全部符合条件的成员"
    ) : (
      <>
        {match.direct ? "直接选中" : !match.groups.length ? "未选中" : null}
        {groups(match.groups)}
      </>
    )
  const link = (href: string, label: string) => (
    <Link onClick={close} className="text-primary underline" href={href}>
      {label}
    </Link>
  )
  return (
    <div className="space-y-3 text-sm break-words">
      <div className="flex items-center justify-between">
        <Result item={r} />
        <span className="text-muted-foreground">
          {new Date(r.checkedAt).toLocaleString()}
        </span>
      </div>
      <div>
        <strong>{r.member.displayName}</strong> →{" "}
        <strong>{app.displayName}</strong> · {app.protocol.toUpperCase()}
      </div>
      {conditions.length > 0 && (
        <ul className="list-inside list-disc rounded-md bg-muted p-3">
          {conditions.map((k) => (
            <li key={k}>{reasons[k]}</li>
          ))}
        </ul>
      )}
      <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2">
        <dt>组织与成员</dt>
        <dd>
          {conditions
            .filter((k) =>
              [
                "manualBlock",
                "organizationDisabled",
                "memberDeparted",
              ].includes(k)
            )
            .map((k) => reasons[k])
            .join("、") || "未受限"}
        </dd>
        <dt>生命周期管理</dt>
        <dd>
          {authority?.displayName || "MemberID"}{" "}
          {authority?.confirmedAt && (
            <>
              {" "}
              · 最近在职确认 {new Date(authority.confirmedAt).toLocaleString()}
              （
              {Math.max(
                0,
                Math.floor(
                  (Date.parse(r.checkedAt) -
                    Date.parse(authority.confirmedAt)) /
                    3600000
                )
              )}{" "}
              小时前）
            </>
          )}
        </dd>
        <dt>应用</dt>
        <dd>
          {r.owner ? "本组织拥有" : "本组织已接入"} ·{" "}
          {conditions
            .filter((k) =>
              ["applicationDisabled", "organizationPolicy"].includes(k)
            )
            .map((k) => reasons[k])
            .join("、") || "允许登录"}
        </dd>
        <dt>成员准入</dt>
        <dd>{source(r.admission)}</dd>
        {r.username && (
          <>
            <dt>SAML 用户名</dt>
            <dd>
              {r.optional ? "可选" : "必需"} · {reasons[r.username]}
            </dd>
          </>
        )}
      </dl>
      {r.access && (
        <section className="space-y-2 rounded-md border p-3">
          <h3 className="font-medium">授权 groups 后 UserInfo 可见的成员组</h3>
          {r.access.visibleGroups.length
            ? groups(r.access.visibleGroups)
            : "无"}
          <h3 className="font-medium">已批准的 API 权限</h3>
          {!r.access.resources.items.length && <p>未找到当前有效的批准</p>}
          {r.access.resources.items.map((api) => (
            <details key={api.id} className="border-t py-2">
              <summary className="cursor-pointer break-all">
                {api.displayName} · {api.id}
              </summary>
              {api.scopes.map((scope) => {
                const matches =
                  scope.mode === "all" ||
                  scope.direct ||
                  scope.groups.length > 0
                const status = !matches
                  ? "不符合范围"
                  : r.result === "clear"
                    ? "可申请"
                    : r.result === "blocked"
                      ? "登录受阻"
                      : "待核实"
                return (
                  <div
                    key={scope.scope}
                    className="mt-2 border-l-2 pl-3 break-all"
                  >
                    <strong>{scope.scope}</strong> · {status}
                    <div>{source(scope)}</div>
                  </div>
                )
              })}
            </details>
          ))}
          {r.access.resources.nextAfter && (
            <Button
              disabled={pending}
              variant="outline"
              onClick={() => resources(r.access!.resources.nextAfter!)}
            >
              下一页 API
            </Button>
          )}
          <MemberGrants
            organizationId={org}
            memberId={r.member.id}
            request={request}
          />
        </section>
      )}
      <section className="divide-y rounded-md border px-3">
        <h3 className="py-2 font-medium">登录方式</h3>
        {r.methods.map((m, i) => (
          <div className="flex justify-between gap-3 py-2" key={i}>
            <span>
              {methodNames[m.method]}{" "}
              {m.displayName && m.providerId
                ? link(
                    routeURL({
                      org,
                      view: "providers",
                      provider: m.providerId,
                    }),
                    m.displayName
                  )
                : null}
            </span>
            <span>{m.reasons.map((k) => reasons[k]).join("、") || "可用"}</span>
          </div>
        ))}
        {!r.methods.length && <p className="py-2">没有绑定</p>}
      </section>
      <div className="flex flex-wrap gap-4">
        {link(
          routeURL({ org, view: "members", member: r.member.id }),
          r.username === "missingUsername" ? "设置用户名" : "查看成员状态"
        )}
        {link(
          routeURL({
            org,
            view: saml ? "saml-service-providers" : "oidc-applications",
            join: app.id,
          }),
          "管理准入"
        )}
        {saml &&
          r.owner &&
          link(
            routeURL({
              org,
              view: "saml-service-providers",
              serviceProvider: app.id,
            }),
            "配置用户名映射"
          )}
      </div>
      <p className="text-muted-foreground">
        实际登录时仍需完成身份验证并通过当时的策略检查。应用内权限由应用决定。
      </p>
    </div>
  )
}

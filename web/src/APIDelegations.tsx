import { useState, type FormEvent } from "react"
import type { APIResource } from "@/APIResources"
import { RecordIdentifier } from "@/components/directory"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldLabel, FieldGroup } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RequestError } from "@/request-error"

type Policy = {
  id: string
  clientName: string
  clientId: string
  organizationId: string
  clientOwnerId: string
  source: APIResource
  target: APIResource
  approvedBy: string[]
  active: boolean
  withdrawn: boolean
  revision: number
  actorClientId?: string
  secret?: string
}

const proposalFields = [
  ["clientId", "应用客户端 ID"],
  ["sourceId", "代办方 API 资源 ID"],
  ["sourceScope", "代办所需权限名"],
  ["targetId", "目标 API 资源 ID"],
  ["targetScopes", "允许代办的目标权限名（空格分隔）"],
]

export function APIDelegations({
  owner,
  request,
  csrf,
}: {
  owner: { id: string; displayName: string }
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  csrf: string
}) {
  const path = `/api/organizations/${owner.id}/api-delegations`
  const [page, setPage] = useState<"search" | "propose" | "review">()
  const [policy, setPolicy] = useState<Policy>()
  const [error, setError] = useState("")
  const [pending, setPending] = useState(false)
  const [confirm, setConfirm] = useState<"approve" | "withdraw">()
  const roles = policy
    ? [
        ["使用组织", policy.organizationId],
        ["应用方", policy.clientOwnerId],
        ["代办方", policy.source.ownerOrganizationId],
        ["目标方", policy.target.ownerOrganizationId],
      ]
    : []
  const own = roles
    .filter(([, id]) => id === owner.id)
    .map(([role]) => role)
    .join("、")
  function navigate(next?: "search" | "propose") {
    setPolicy(undefined)
    setPage(next)
    setError("")
    setConfirm(undefined)
  }
  async function load(id: string, method: string, body?: object) {
    setPending(true)
    setError("")
    try {
      const result = await request<Policy>(
        id ? `${path}/${encodeURIComponent(id)}` : path,
        {
          method,
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: body ? JSON.stringify(body) : undefined,
        }
      )
      setPolicy(result)
      setConfirm(undefined)
      setPage("review")
    } catch (e) {
      setError(
        e instanceof RequestError && e.status === 409
          ? "审批状态已改变，请重新查询。"
          : "请检查组织、应用、资源、权限或委托 ID。"
      )
    } finally {
      setPending(false)
    }
  }
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const data = new FormData(e.currentTarget)
    const field = (k: string) => String(data.get(k) ?? "").trim()
    if (page === "search") {
      const id = field("id")
      if (!/^[a-f0-9-]{36}$/.test(id)) {
        setError("请填写有效的委托 ID。")
        return
      }
      void load(id, "GET")
    }
    if (page === "propose")
      void load("", "POST", {
        ...Object.fromEntries(
          proposalFields.map(([name]) => [name, field(name)])
        ),
        targetScopes: field("targetScopes").split(/\s+/),
      })
  }
  return (
    <>
      <Button variant="outline" onClick={() => navigate("search")}>
        API 委托
      </Button>
      <Dialog
        open={!!page}
        onOpenChange={(open) => {
          if (!open && !pending) navigate()
        }}
      >
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>API 委托 · {owner.displayName}</DialogTitle>
          </DialogHeader>
          {policy?.secret && policy.actorClientId ? (
            <>
              <p role="alert">代办方密钥仅显示一次，请安全保存。</p>
              <Field>
                <FieldLabel>委托 ID</FieldLabel>
                <RecordIdentifier value={policy.id} label="委托 ID" />
              </Field>
              <Field>
                <FieldLabel>代办客户端 ID</FieldLabel>
                <RecordIdentifier
                  value={policy.actorClientId}
                  label="代办客户端 ID"
                />
              </Field>
              <Field>
                <FieldLabel>代办密钥</FieldLabel>
                <RecordIdentifier value={policy.secret} label="代办密钥" />
              </Field>
              <DialogFooter>
                <Button onClick={() => navigate()}>完成</Button>
              </DialogFooter>
            </>
          ) : policy ? (
            <>
              <Field>
                <FieldLabel>
                  委托 ID ·{" "}
                  {policy.withdrawn
                    ? "已撤回"
                    : policy.active
                      ? "已生效"
                      : "待批准"}
                </FieldLabel>
                <RecordIdentifier value={policy.id} label="委托 ID" />
              </Field>
              <div className="text-sm break-all">
                应用 · {policy.clientName}（{policy.clientId}）
              </div>
              {[policy.source, policy.target].map((resource, index) => (
                <div key={resource.id} className="space-y-1 text-sm break-all">
                  <strong>
                    {index === 0 ? "代办方" : "目标方"} · {resource.displayName}
                  </strong>
                  <div>{resource.resourceUri}</div>
                  {resource.scopes.map((scope) => (
                    <div key={scope.name}>
                      {resource.id}/{scope.name} · {scope.description}
                    </div>
                  ))}
                </div>
              ))}
              <dl className="grid grid-cols-[auto_1fr_auto] gap-2 text-sm">
                {roles.map(([role, id]) => (
                  <div key={role} className="contents">
                    <dt>{role}</dt>
                    <dd className="break-all">{id}</dd>
                    <dd>
                      {policy.approvedBy.includes(id) ? "已批准" : "待批准"}
                    </dd>
                  </div>
                ))}
              </dl>
              <div className="min-h-12" aria-live="polite">
                {confirm === "approve" && (
                  <p>
                    确认以{own}身份，允许代办方代表成员向目标 API 申请上述权限？
                  </p>
                )}
                {confirm === "withdraw" && (
                  <p>
                    撤回将立即停止换取和续期，无法恢复。离线验证的令牌可能继续有效至到期。
                  </p>
                )}
                <p className="text-destructive" role="alert">
                  {error}
                </p>
              </div>
              <DialogFooter>
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => {
                    if (confirm) {
                      setConfirm(undefined)
                      setError("")
                    } else navigate("search")
                  }}
                >
                  {confirm ? "取消" : "返回"}
                </Button>
                {confirm ? (
                  <Button
                    disabled={pending}
                    variant={confirm === "withdraw" ? "destructive" : "default"}
                    onClick={() =>
                      load(policy.id, "PUT", {
                        expectedRevision: policy.revision,
                        operation: confirm,
                      })
                    }
                  >
                    {confirm === "withdraw" ? "确认撤回" : "确认批准"}
                  </Button>
                ) : (
                  !policy.withdrawn && (
                    <>
                      <Button
                        variant="destructive"
                        onClick={() => setConfirm("withdraw")}
                      >
                        撤回委托
                      </Button>
                      {!policy.approvedBy.includes(owner.id) && (
                        <Button onClick={() => setConfirm("approve")}>
                          批准委托
                        </Button>
                      )}
                    </>
                  )
                )}
              </DialogFooter>
            </>
          ) : (
            <form key={page} onSubmit={submit}>
              <FieldGroup>
                {page === "search" ? (
                  <Field>
                    <FieldLabel htmlFor="delegation-id">委托 ID</FieldLabel>
                    <Input
                      id="delegation-id"
                      name="id"
                      required
                      disabled={pending}
                    />
                  </Field>
                ) : (
                  proposalFields.map(([name, label]) => (
                    <Field key={name}>
                      <FieldLabel htmlFor={"delegation-" + name}>
                        {label}
                      </FieldLabel>
                      <Input
                        name={name}
                        id={"delegation-" + name}
                        required
                        disabled={pending}
                      />
                    </Field>
                  ))
                )}
              </FieldGroup>
              <p className="min-h-10 text-destructive" role="alert">
                {error}
              </p>
              <DialogFooter>
                <Button
                  type="button"
                  disabled={pending}
                  variant="outline"
                  onClick={() =>
                    navigate(page === "search" ? "propose" : "search")
                  }
                >
                  {page === "search" ? "发起委托" : "返回"}
                </Button>
                <Button type="submit" disabled={pending}>
                  {page === "search" ? "查询委托" : "提交提案"}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </>
  )
}

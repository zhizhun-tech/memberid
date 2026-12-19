import { useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RequestError } from "@/request-error"

import { changeDecision, decisionChanges, type Decision } from "./api-decisions"
import { APIScopeSelections } from "./APIScopeSelections"

const labels = {
  resource: "资源方允许该应用申请",
  client: "应用方选择申请",
  consumer: "使用方允许本组织成员授权",
}

export type AccessReview = {
  clientId: string
  clientName: string
  clientOwnerName: string
  clientOwnerId: string
  resourceId: string
  displayName: string
  resourceOwnerName: string
  resourceOwnerId: string
  resourceUri: string
  available: { name: string; description: string }[]
  selected?: string[]
  selectionNames?: Record<string, string>
  decisions: Decision[]
  review: string
}

export function APIAccess({
  owner,
  request,
  csrf,
}: {
  owner: { id: string; displayName: string }
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  csrf: string
}) {
  const [open, setOpen] = useState(false)
  const [review, setReview] = useState<AccessReview>()
  const [decisions, setDecisions] = useState<Decision[]>([])
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const [saved, setSaved] = useState(false)
  function start() {
    setError("")
    setSaved(false)
    setReview(undefined)
    setOpen(true)
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending || incomplete) return
    const form = new FormData(event.currentTarget)
    const clientId = review?.clientId ?? String(form.get("clientId")).trim()
    const resourceId =
      review?.resourceId ?? String(form.get("resourceId")).trim()
    const path = `/api/organizations/${owner.id}/api-access/${encodeURIComponent(clientId)}/${encodeURIComponent(resourceId)}`
    setPending(true)
    setError("")
    try {
      if (!review) {
        const result = await request<AccessReview>(path)
        setReview(result)
        setDecisions(result.decisions)
      } else {
        await request(path, {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({
            expectedReview: review.review,
            decisions: decisionChanges(review.decisions, decisions),
          }),
        })
        setSaved(true)
        setOpen(false)
      }
    } catch (e) {
      if (e instanceof RequestError && e.status === 409)
        setError("审批内容已变更，请返回重新查询。")
      else if (e instanceof RequestError && e.status === 404 && review)
        setError("授权、成员或成员组已不可用，请返回重新查询。")
      else if (e instanceof RequestError && e.status === 404)
        setError("未找到可审批的授权，请核对 ID、上游审批和应用启用状态。")
      else setError(e instanceof Error ? e.message : "操作失败，请重试。")
    } finally {
      setPending(false)
    }
  }
  function change(index: number, scopes: string[], preauthorized?: boolean) {
    setDecisions(changeDecision(decisions, index, scopes, preauthorized))
  }
  const offer = decisions.find((d) => d.authority === "resource")
  const consumer = decisions.find((d) => d.authority === "consumer")
  const incomplete = consumer?.scopes.some(
    (name) => !consumer.selections?.some((s) => s.scope === name)
  )
  const selection = decisions.find((d) => d.authority === "client")
  const selected =
    selection?.scopes ??
    review?.selected?.filter((name) => !offer || offer.scopes.includes(name)) ??
    []
  return (
    <>
      <span className="self-center text-sm" role="status">
        {saved ? "已保存授权决定" : ""}
      </span>
      <Button variant="outline" onClick={start}>
        API 授权
      </Button>
      <Dialog
        open={open}
        onOpenChange={(show) => {
          if (!pending) setOpen(show)
        }}
      >
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>API 授权 · {owner.displayName}</DialogTitle>
          </DialogHeader>
          <form onSubmit={submit}>
            {!review ? (
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="access-client">客户端 ID</FieldLabel>
                  <Input
                    id="access-client"
                    name="clientId"
                    required
                    readOnly={pending}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="access-resource">资源 ID</FieldLabel>
                  <Input
                    id="access-resource"
                    name="resourceId"
                    required
                    readOnly={pending}
                  />
                </Field>
              </FieldGroup>
            ) : (
              <FieldGroup className="break-all">
                <div className="space-y-2 text-sm">
                  <p>
                    客户端 · {review.clientName}（{review.clientId}）<br />
                    {review.clientOwnerName}（{review.clientOwnerId}）
                  </p>
                  <p>
                    接收方 · {review.displayName}（{review.resourceId}）<br />
                    {review.resourceOwnerName}（{review.resourceOwnerId}）<br />
                    {review.resourceUri}
                  </p>
                  <p>共享数据 · 成员 ID、组织 ID</p>
                </div>
                {decisions.map((d, index) => {
                  const limit =
                    d.authority === "resource"
                      ? undefined
                      : d.authority === "client"
                        ? offer?.scopes
                        : selected
                  return (
                    <fieldset
                      key={d.authority}
                      className="space-y-3"
                      disabled={pending}
                    >
                      <legend className="text-sm font-medium">
                        {labels[d.authority]}
                      </legend>
                      {review.available.map((scope) => (
                        <FieldLabel key={scope.name}>
                          <Checkbox
                            checked={d.scopes.includes(scope.name)}
                            disabled={
                              limit !== undefined && !limit.includes(scope.name)
                            }
                            onCheckedChange={(checked) =>
                              change(
                                index,
                                checked
                                  ? [...d.scopes, scope.name].sort()
                                  : d.scopes.filter((s) => s !== scope.name)
                              )
                            }
                          />
                          {scope.name} · {scope.description}
                        </FieldLabel>
                      ))}
                      {d.authority === "consumer" && (
                        <FieldLabel>
                          <Checkbox
                            disabled={d.scopes.length === 0}
                            checked={d.preauthorized}
                            onCheckedChange={(checked) =>
                              change(index, d.scopes, checked)
                            }
                          />
                          免个人确认（仅在线访问）
                        </FieldLabel>
                      )}
                    </fieldset>
                  )
                })}
                {consumer && (
                  <APIScopeSelections
                    key={review.review}
                    base={`/api/organizations/${owner.id}`}
                    review={review}
                    decisions={decisions}
                    decision={consumer}
                    change={(value) =>
                      setDecisions(
                        decisions.map((d) => (d === consumer ? value : d))
                      )
                    }
                    request={request}
                    csrf={csrf}
                    disabled={pending}
                    incomplete={!!incomplete}
                  />
                )}
                <p className="text-sm text-muted-foreground">
                  撤回权限会终止依赖它的批准、委托和整笔授权。仅调整成员范围时，失去最后一条授权途径的成员须在恢复资格后重新授权该权限。离线验证的令牌可能继续有效至到期。
                </p>
              </FieldGroup>
            )}
            <p role="alert" className="min-h-8 py-1 text-sm text-destructive">
              {error}
            </p>
            <DialogFooter>
              {review && (
                <Button
                  type="button"
                  disabled={pending}
                  variant="outline"
                  onClick={start}
                >
                  返回
                </Button>
              )}
              <Button type="submit" disabled={pending || incomplete}>
                {review ? "确认保存" : "查询授权"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}

import { useEffect, useState } from "react"
import type { APIResource } from "@/APIResources"
import { RecordIdentifier, RecordTime } from "@/components/directory"
import { Button } from "@/components/ui/button"
import { DialogFooter } from "@/components/ui/dialog"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { RequestError } from "@/request-error"

type Verifier = {
  id: string
  displayName: string
  organizationIds: string[]
  invalidOrganizationIds: string[]
  allOrganizations: boolean
  revision: number
  current: boolean
  revoked: boolean
  credentialId?: string
  lastUsedAt?: string
  previousCredentialId?: string
  previousLastUsedAt?: string
  retireAt?: string
  overlapping: boolean
}
type Operation =
  | "issue"
  | "update"
  | "stage"
  | "finish"
  | "cancel"
  | "revoke"
  | "revokeCredential"

function status(v: Verifier) {
  if (v.revoked) return "已撤销"
  if (!v.current) return "已失效"
  if (v.overlapping) return v.credentialId ? "轮换中" : "仅旧凭据"
  if (!v.credentialId) return "无有效凭据"
  return v.invalidOrganizationIds.length ? "部分失效" : "有效"
}

export function APIVerifiers({
  resource,
  request,
  csrf,
  pending,
  setPending,
  back,
}: {
  resource: APIResource
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  csrf: string
  pending: boolean
  setPending: (b: boolean) => void
  back: () => void
}) {
  const path = `/api/organizations/${resource.ownerOrganizationId}/api-resources/${resource.id}/verifiers`
  const [items, setItems] = useState<Verifier[]>()
  const [selected, setSelected] = useState<Verifier | "new">()
  const [name, setName] = useState("")
  const [ids, setIds] = useState("")
  const [all, setAll] = useState(false)
  const [issued, setIssued] = useState<{
    id: string
    secret: string
    retireAt?: string
  }>()
  const [minutes, setMinutes] = useState("60")
  const [target, setTarget] = useState("")
  const [error, setError] = useState("")
  const [confirm, setConfirm] = useState<Operation>()
  const existing = selected === "new" ? undefined : selected
  const editable = !existing || existing.current
  const organizationIds = ids.trim() ? ids.trim().split(/[\s,，]+/) : []
  const valid = name.trim() && (all || organizationIds.length > 0)
  const dirty =
    existing &&
    (existing.displayName !== name.trim() ||
      existing.allOrganizations !== all ||
      (!all && existing.organizationIds.join() !== organizationIds.join()))
  const confirmations: Record<Operation, string> = {
    issue: !existing
      ? "确认创建验证器并签发凭据？"
      : existing.credentialId
        ? "立即轮换将使原凭据立即失效。"
        : "确认签发新凭据？",
    update: "确认保存名称及组织范围？更改将立即生效。",
    stage: `签发新凭据后，原凭据将在 ${minutes} 分钟后自动失效。`,
    finish: "提前结束轮换将使旧凭据立即失效。",
    cancel: "取消轮换将撤销新凭据，并取消旧凭据的到期时间。",
    revoke: "确认撤销此验证器及其全部凭据？",
    revokeCredential: `确认立即撤销凭据 ${target}？其他凭据的有效期保持不变。`,
  }
  async function refresh() {
    setPending(true)
    setError("")
    try {
      const data = await request<{ items: Verifier[] }>(path)
      setItems(data.items)
      const item = data.items.find((v) => v.id === existing?.id)
      if (existing && item?.revision === existing.revision) setSelected(item)
      else if (existing) setError("验证器已变化，请返回列表重新选择。")
    } catch {
      setError("无法刷新凭据，请重试。")
    } finally {
      setPending(false)
    }
  }
  useEffect(() => {
    let stopped = false
    request<{ items: Verifier[] }>(path)
      .then((data) => {
        if (!stopped) setItems(data.items)
      })
      .catch(() => {
        if (!stopped) setError("无法读取凭据，请返回后重试。")
      })
    return () => {
      stopped = true
    }
  }, [path, request])
  function select(v?: Verifier | "new") {
    const item = v === "new" ? undefined : v
    setSelected(v)
    setMinutes("60")
    setTarget("")
    setName(item?.displayName ?? "")
    setIds(item?.organizationIds.join("\n") ?? "")
    setAll(item?.allOrganizations ?? false)
    setConfirm(undefined)
    setIssued(undefined)
    setError("")
  }
  async function change(operation: Operation) {
    setPending(true)
    setError("")
    try {
      const result = await request<Verifier & { secret?: string }>(path, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({
          id: existing?.id,
          operation,
          overlapMinutes: operation === "stage" ? Number(minutes) : undefined,
          credentialId: operation === "revokeCredential" ? target : undefined,
          ...(!existing || operation === "update"
            ? {
                displayName: name.trim(),
                allOrganizations: all,
                organizationIds: all ? [] : organizationIds,
              }
            : {}),
          expectedResourceRevision: resource.revision,
          expectedRevision: existing?.revision ?? 0,
        }),
      })
      const { secret, ...updated } = result
      setItems((current) => [
        ...(current ?? []).filter((v) => v.id !== updated.id),
        updated,
      ])
      select()
      if (secret && updated.credentialId)
        setIssued({
          id: updated.credentialId,
          secret,
          retireAt: updated.overlapping ? updated.retireAt : undefined,
        })
    } catch (e) {
      setConfirm(undefined)
      setError(
        e instanceof RequestError && e.status === 409
          ? "验证器或资源状态已变化，请重新打开后核对。"
          : "操作未确认，请核对验证器状态、组织 ID 和权限。"
      )
    } finally {
      setPending(false)
    }
  }
  return (
    <>
      <h3 className="font-medium">令牌查询凭据</h3>
      {issued ? (
        <>
          <p role="alert">密钥仅显示一次，请安全保存。</p>
          {issued.retireAt && (
            <p>
              旧凭据到期时间 <RecordTime value={issued.retireAt} />
            </p>
          )}
          <Field>
            <FieldLabel>查询凭据 ID</FieldLabel>
            <RecordIdentifier value={issued.id} label="查询凭据 ID" />
          </Field>
          <Field>
            <FieldLabel>查询密钥</FieldLabel>
            <RecordIdentifier value={issued.secret} label="查询密钥" />
          </Field>
          <DialogFooter>
            <Button onClick={() => select()}>完成</Button>
          </DialogFooter>
        </>
      ) : !selected ? (
        <>
          {items?.length === 0 && (
            <p className="text-sm text-muted-foreground">暂无验证器</p>
          )}
          {items?.map((v) => (
            <Button
              key={v.id}
              className="h-auto justify-between py-3"
              variant="outline"
              disabled={pending}
              onClick={() => select(v)}
            >
              <span className="min-w-0 text-left">
                <span className="block truncate">{v.displayName}</span>
                <span className="block truncate text-xs text-muted-foreground">
                  {v.allOrganizations
                    ? "所有授权组织"
                    : `${v.organizationIds.length} 个指定组织`}{" "}
                  · {v.id}
                </span>
              </span>
              <span>{status(v)}</span>
            </Button>
          ))}
          <p className="text-destructive" role="alert">
            {error}
          </p>
          <DialogFooter>
            <Button variant="outline" onClick={back}>
              返回
            </Button>
            <Button
              disabled={!items || !resource.enabled}
              onClick={() => select("new")}
            >
              新建验证器
            </Button>
          </DialogFooter>
        </>
      ) : (
        <>
          {existing && (
            <Field>
              <FieldLabel>验证器 ID</FieldLabel>
              <RecordIdentifier value={existing.id} label="验证器 ID" />
            </Field>
          )}
          {existing && !existing.revoked && (
            <div className="grid gap-3 rounded-lg border p-3 text-sm">
              <div className="flex items-center justify-between">
                <span className="font-medium">{status(existing)}</span>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={pending || !!confirm}
                  onClick={refresh}
                >
                  刷新使用情况
                </Button>
              </div>
              {[
                {
                  id: existing.credentialId,
                  used: existing.lastUsedAt,
                  label: "当前凭据",
                  expired: false,
                },
                {
                  id: existing.previousCredentialId,
                  used: existing.previousLastUsedAt,
                  label: "旧凭据",
                  expired: !existing.overlapping,
                },
              ].map(
                ({ id, used, label, expired }) =>
                  id && (
                    <div key={id} className="grid min-w-0 gap-1 border-t pt-2">
                      <div className="flex items-center justify-between gap-2">
                        <span>
                          {label}
                          {expired ? "（已到期）" : ""}
                        </span>
                        {!expired && (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={pending || !!dirty || !!confirm}
                            onClick={() => {
                              setTarget(id)
                              setConfirm("revokeCredential")
                            }}
                          >
                            撤销{label}
                          </Button>
                        )}
                      </div>
                      <RecordIdentifier value={id} label={label + " ID"} />
                      <span className="text-muted-foreground">
                        最近成功使用{" "}
                        {used ? <RecordTime value={used} /> : "暂无记录"}
                      </span>
                    </div>
                  )
              )}
              {existing.retireAt && (
                <span>
                  旧凭据到期时间 <RecordTime value={existing.retireAt} />
                </span>
              )}
              {editable && existing.credentialId && (
                <fieldset
                  className="flex flex-wrap items-end gap-2"
                  disabled={pending || !!dirty || !!confirm}
                >
                  {existing.overlapping ? (
                    <>
                      <Button
                        variant="outline"
                        onClick={() => setConfirm("cancel")}
                      >
                        取消轮换
                      </Button>
                      <Button onClick={() => setConfirm("finish")}>
                        提前结束轮换
                      </Button>
                    </>
                  ) : (
                    <>
                      <div className="grid gap-2">
                        <FieldLabel htmlFor="overlap-minutes">
                          并存时间（1–1440 分钟）
                        </FieldLabel>
                        <Input
                          id="overlap-minutes"
                          type="number"
                          min={1}
                          max={1440}
                          step={1}
                          value={minutes}
                          onChange={(e) => setMinutes(e.target.value)}
                        />
                      </div>
                      <Button
                        disabled={
                          !Number.isInteger(Number(minutes)) ||
                          Number(minutes) < 1 ||
                          Number(minutes) > 1440
                        }
                        onClick={() => setConfirm("stage")}
                      >
                        分阶段轮换
                      </Button>
                    </>
                  )}
                </fieldset>
              )}
            </div>
          )}
          <fieldset
            disabled={pending || !!confirm || !editable}
            className="grid gap-4"
          >
            <Field>
              <FieldLabel htmlFor="verifier-name">验证器名称</FieldLabel>
              <Input
                id="verifier-name"
                value={name}
                maxLength={128}
                autoComplete="off"
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={all}
                onChange={(e) => setAll(e.target.checked)}
              />
              所有当前及未来授权的组织
            </label>
            {all ? (
              <p className="text-sm text-destructive">
                新组织授权后将自动纳入查询范围。凭据泄露会影响所有授权组织。
              </p>
            ) : (
              <Field>
                <FieldLabel htmlFor="verifier-organizations">
                  使用组织 ID（每行一个）
                </FieldLabel>
                <Textarea
                  id="verifier-organizations"
                  value={ids}
                  onChange={(e) => setIds(e.target.value)}
                />
              </Field>
            )}
          </fieldset>
          {!!existing?.invalidOrganizationIds.length && (
            <p className="text-sm break-all text-destructive">
              已失效的组织 ID：{existing.invalidOrganizationIds.join("、")}
            </p>
          )}
          <div className="min-h-12" aria-live="polite">
            {confirm && <p className="break-all">{confirmations[confirm]}</p>}
            <p className="text-destructive" role="alert">
              {error}
            </p>
          </div>
          <DialogFooter className="flex-wrap">
            <Button
              variant="outline"
              disabled={pending}
              onClick={() => (confirm ? setConfirm(undefined) : select())}
            >
              {confirm ? "取消" : "返回"}
            </Button>
            {confirm ? (
              <Button
                disabled={pending}
                variant={
                  confirm.startsWith("revoke") ? "destructive" : "default"
                }
                onClick={() => change(confirm)}
              >
                确认
              </Button>
            ) : (
              <>
                {existing && !existing.revoked && (
                  <Button
                    disabled={pending || !!dirty}
                    variant="destructive"
                    onClick={() => setConfirm("revoke")}
                  >
                    撤销验证器
                  </Button>
                )}
                {existing && editable && (
                  <Button
                    disabled={pending || !valid || !dirty}
                    variant="outline"
                    onClick={() => setConfirm("update")}
                  >
                    保存修改
                  </Button>
                )}
                {editable &&
                  !(existing?.overlapping && existing.credentialId) && (
                    <Button
                      disabled={pending || !valid || !!dirty}
                      onClick={() => setConfirm("issue")}
                    >
                      {existing?.credentialId
                        ? "立即轮换"
                        : existing
                          ? "签发新凭据"
                          : "创建并签发"}
                    </Button>
                  )}
              </>
            )}
          </DialogFooter>
        </>
      )}
    </>
  )
}

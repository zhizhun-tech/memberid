import { useEffect, useState } from "react"
import type { APIResource } from "@/APIResources"
import { RecordIdentifier } from "@/components/directory"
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
}
type Operation = "issue" | "update" | "revoke"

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
  const [issued, setIssued] = useState<{ id: string; secret: string }>()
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
        setIssued({ id: updated.credentialId, secret })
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
              <span>
                {v.revoked
                  ? "已撤销"
                  : !v.current
                    ? "已失效"
                    : v.invalidOrganizationIds.length
                      ? "部分失效"
                      : "有效"}
              </span>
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
          {existing?.credentialId && (
            <Field>
              <FieldLabel>查询凭据 ID</FieldLabel>
              <RecordIdentifier
                value={existing.credentialId}
                label="查询凭据 ID"
              />
            </Field>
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
            {confirm && (
              <p>
                {confirm === "revoke"
                  ? "确认撤销此验证器及其全部凭据？"
                  : confirm === "update"
                    ? "确认保存名称及组织范围？更改将立即生效。"
                    : existing
                      ? "确认立即轮换？原凭据将立即失效。"
                      : "确认创建验证器并签发凭据？"}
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
              onClick={() => (confirm ? setConfirm(undefined) : select())}
            >
              {confirm ? "取消" : "返回"}
            </Button>
            {confirm ? (
              <Button
                disabled={pending}
                variant={confirm === "revoke" ? "destructive" : "default"}
                onClick={() => change(confirm)}
              >
                确认
              </Button>
            ) : (
              <>
                {existing && !existing.revoked && (
                  <Button
                    disabled={!!dirty}
                    variant="destructive"
                    onClick={() => setConfirm("revoke")}
                  >
                    撤销
                  </Button>
                )}
                {existing && editable && (
                  <Button
                    disabled={!valid || !dirty}
                    variant="outline"
                    onClick={() => setConfirm("update")}
                  >
                    保存修改
                  </Button>
                )}
                {editable && (
                  <Button
                    disabled={!valid || !!dirty}
                    onClick={() => setConfirm("issue")}
                  >
                    {existing ? "立即轮换" : "创建并签发"}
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

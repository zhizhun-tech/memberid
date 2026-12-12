import { useEffect, useState } from "react"
import type { APIResource } from "@/APIResources"
import { RecordIdentifier } from "@/components/directory"
import { Button } from "@/components/ui/button"
import { DialogFooter } from "@/components/ui/dialog"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RequestError } from "@/request-error"

type Verifier = {
  organizationId: string
  revision: number
  current: boolean
  verifierId?: string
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
  const [consumer, setConsumer] = useState("")
  const [issued, setIssued] = useState<{ id: string; secret: string }>()
  const [error, setError] = useState("")
  const [confirm, setConfirm] = useState<"issue" | "revoke">()
  const existing = items?.find((v) => v.organizationId === consumer)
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
  async function change() {
    setPending(true)
    setError("")
    try {
      const result = await request<Verifier & { secret?: string }>(path, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({
          organizationId: consumer,
          operation: confirm,
          expectedResourceRevision: resource.revision,
          expectedRevision: existing?.revision ?? 0,
        }),
      })
      const { secret, ...updated } = result
      setItems((current) => [
        ...(current ?? []).filter((v) => v.organizationId !== consumer),
        updated,
      ])
      if (secret && updated.verifierId)
        setIssued({ id: updated.verifierId, secret })
      setConfirm(undefined)
    } catch (e) {
      setError(
        e instanceof RequestError && e.status === 409
          ? "凭据或资源状态已变化，请刷新后重试。"
          : "操作失败，请核对使用组织 ID 和权限。"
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
          <p className="break-all">使用组织 {consumer}</p>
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
            <Button onClick={back}>完成</Button>
          </DialogFooter>
        </>
      ) : (
        <>
          <Field>
            <FieldLabel htmlFor="verifier-organization">使用组织 ID</FieldLabel>
            <Input
              id="verifier-organization"
              value={consumer}
              autoComplete="off"
              disabled={pending || !!confirm}
              onChange={(e) => {
                setConsumer(e.target.value.trim())
                setError("")
              }}
            />
          </Field>
          {items?.map((v) => (
            <Button
              key={v.organizationId}
              className="justify-between"
              variant={v === existing ? "secondary" : "outline"}
              disabled={pending || !!confirm}
              onClick={() => {
                setConsumer(v.organizationId)
                setError("")
              }}
            >
              <span className="truncate">{v.organizationId}</span>
              <span>
                {v.current ? "已签发" : v.verifierId ? "已失效" : "已撤销"}
              </span>
            </Button>
          ))}
          <div className="min-h-12" aria-live="polite">
            {confirm && (
              <p>
                {confirm === "revoke"
                  ? "确认撤销此组织的查询凭据？"
                  : existing?.verifierId
                    ? "确认轮换？原凭据将立即失效。"
                    : "确认向此 API 签发仅限该使用组织的查询凭据？"}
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
                } else back()
              }}
            >
              {confirm ? "取消" : "返回"}
            </Button>
            {confirm ? (
              <Button
                variant={confirm === "revoke" ? "destructive" : "default"}
                disabled={pending}
                onClick={change}
              >
                {confirm === "revoke" ? "确认撤销" : "确认签发"}
              </Button>
            ) : (
              <>
                {existing?.verifierId && (
                  <Button
                    variant="destructive"
                    onClick={() => setConfirm("revoke")}
                  >
                    撤销
                  </Button>
                )}
                <Button
                  disabled={!items || !consumer || !resource.enabled}
                  onClick={() => setConfirm("issue")}
                >
                  {existing?.verifierId ? "轮换" : "签发"}
                </Button>
              </>
            )}
          </DialogFooter>
        </>
      )}
    </>
  )
}

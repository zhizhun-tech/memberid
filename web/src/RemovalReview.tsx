import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"

type Entry = { id: string; displayName: string }
type Effect = {
  memberId: string
  application: Entry & { protocol: string }
  kind: "visibility" | "admission" | "scope"
  resourceId?: string
  resourceName?: string
  scope?: string
  direct: boolean
  remaining: Entry[]
}
type Preview = { effects: Effect[]; review: string }

export function RemovalReview({
  path,
  revision,
  members,
  request,
  csrf,
  pending,
  confirm,
  label = "确认移出",
}: {
  path: string
  revision: number
  members: Entry[]
  request: <T>(path: string, init: RequestInit) => Promise<T>
  csrf: string
  pending: boolean
  confirm: (review: string) => void
  label?: string
}) {
  const [result, setResult] = useState<{
    key: string
    preview?: Preview
    error?: string
  }>()
  const [retry, setRetry] = useState(0)
  const body = JSON.stringify({ revision, remove: members.map((m) => m.id) })
  const key = path + body + retry
  useEffect(() => {
    const controller = new AbortController()
    request<Preview>(path + "/members/preview", {
      method: "POST",
      body,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    })
      .then((preview) => {
        if (!controller.signal.aborted) setResult({ key, preview })
      })
      .catch((e) => {
        if (!controller.signal.aborted) setResult({ key, error: e.message })
      })
    return () => controller.abort()
  }, [body, csrf, path, request, key])
  const current = result?.key === key ? result : undefined
  const preview = current?.preview
  return (
    <section className="space-y-2 text-sm break-all">
      <h3 className="font-medium">移出影响</h3>
      <div className="h-40 space-y-2 overflow-auto" aria-live="polite">
        {!current ? (
          "正在检查…"
        ) : !preview ? (
          <p role="alert" className="text-destructive">
            {current.error || "无法核对影响"}
          </p>
        ) : preview.effects.length === 0 ? (
          "没有受影响的应用规则"
        ) : (
          preview.effects.map((e) => {
            const app = e.application
            const lost = !e.direct && !e.remaining.length
            return (
              <div
                key={[e.memberId, app.id, e.kind, e.resourceId, e.scope].join(
                  "/"
                )}
                className="border-t pt-2"
              >
                {members.length > 1 && (
                  <div>
                    {members.find((m) => m.id === e.memberId)?.displayName} ·{" "}
                    {e.memberId}
                  </div>
                )}
                <strong>{app.displayName}</strong> ·{" "}
                {app.protocol.toUpperCase()}
                <div className="text-xs text-muted-foreground">{app.id}</div>
                {e.kind === "visibility" ? (
                  <p>UserInfo 将不再披露此组</p>
                ) : (
                  <>
                    {e.kind === "scope" && (
                      <p>
                        {e.resourceName} · {e.resourceId} / {e.scope}
                      </p>
                    )}
                    <div className={lost ? "text-destructive" : ""}>
                      {e.kind === "admission"
                        ? lost
                          ? "失去登录准入"
                          : "保留登录准入"
                        : lost
                          ? "失去该权限的最后一条授权途径"
                          : "仍符合该权限的成员范围"}
                    </div>
                    {e.direct && <div>直接选中</div>}
                    {e.remaining.map((g) => (
                      <div key={g.id}>
                        {g.displayName} · {g.id}
                      </div>
                    ))}
                  </>
                )}
              </div>
            )
          })
        )}
      </div>
      <p className="min-h-10 text-muted-foreground">
        {!!preview?.effects.length &&
          "应用自行管理已有会话。离线验证的令牌可能在到期前仍可使用。"}
      </p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button
          variant="outline"
          disabled={pending || !current}
          onClick={() => setRetry((v) => v + 1)}
        >
          重新检查
        </Button>
        <Button
          variant="destructive"
          disabled={pending || !preview?.review}
          onClick={() => preview && confirm(preview.review)}
        >
          {label}
        </Button>
      </div>
    </section>
  )
}

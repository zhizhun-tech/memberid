import { Fragment, useEffect, useState } from "react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { RecordTime } from "@/components/directory"

type Grant = {
  id: string
  clientId: string
  clientName: string
  scopes: string[]
  authenticatedAt: string
  expiresAt: string
  state: "active" | "expired" | "revoked"
}
type Page = { items: Grant[]; nextAfter?: string }
type Props = {
  organizationId: string
  memberId: string
  request: (path: string, init: RequestInit) => Promise<unknown>
}
const states = { active: "未到期", expired: "已过期", revoked: "已撤销" }

const outcomes = {
  unavailable: "缺少授权依据，无法核对",
  expired: "授权已过期",
  revoked: "授权已撤销",
  ineligible: "授权已不符合签发条件",
}

type ScopeCheck =
  | { status: keyof typeof outcomes }
  | {
      status: "checked"
      resources: {
        displayName: string
        resourceId: string
        original: string[]
        usable: string[]
        requiresNewAuthorization: string[]
        ineligible: string[]
      }[]
    }

function GrantScopeDetails({
  path,
  request,
}: {
  path: string
  request: Props["request"]
}) {
  const [check, setCheck] = useState<ScopeCheck>()
  const [failed, setFailed] = useState(false)
  const [version, setVersion] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    request(path, { signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) setCheck(data as ScopeCheck)
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true)
      })
    return () => controller.abort()
  }, [path, request, version])
  return (
    <section className="space-y-2 break-all whitespace-normal">
      <div className="flex items-center justify-between gap-2">
        <strong>本次授权的 API 权限</strong>
        <Button
          size="sm"
          variant="outline"
          disabled={!failed && !check}
          onClick={() => {
            setFailed(false)
            setCheck(undefined)
            setVersion((v) => v + 1)
          }}
        >
          重新核对
        </Button>
      </div>
      <div className="min-h-12 space-y-3" aria-live="polite">
        {failed ? (
          <span role="alert">无法核对权限，请稍后重试。</span>
        ) : !check ? (
          "正在核对…"
        ) : check.status !== "checked" ? (
          outcomes[check.status]
        ) : !check.resources.length ? (
          "原授权不含 API 权限"
        ) : (
          check.resources.map((r) => (
            <div className="space-y-1" key={r.resourceId}>
              <div className="font-medium">
                {r.displayName} · {r.resourceId}
              </div>
              <div>原授权范围 · {r.original.join("、")}</div>
              <div>仍可使用 · {r.usable.join("、") || "无"}</div>
              {!!r.requiresNewAuthorization.length && (
                <div>需重新授权 · {r.requiresNewAuthorization.join("、")}</div>
              )}
              {!!r.ineligible.length && (
                <div>当前不符合成员范围 · {r.ineligible.join("、")}</div>
              )}
            </div>
          ))
        )}
      </div>
    </section>
  )
}

export function MemberGrants(props: Props) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        查看应用授权
      </Button>
      {open && <GrantDialog {...props} onClose={() => setOpen(false)} />}
    </>
  )
}
function GrantDialog({
  organizationId,
  memberId,
  request,
  onClose,
}: Props & { onClose: () => void }) {
  const [after, setAfter] = useState("")
  const [selected, setSelected] = useState("")
  const base = `/api/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(memberId)}/grants`
  const [page, setPage] = useState<Page>()
  const [error, setError] = useState("")
  useEffect(() => {
    const controller = new AbortController()
    const query = after ? `?after=${encodeURIComponent(after)}` : ""
    request(base + query, { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) setPage(value as Page)
      })
      .catch((e: Error) => {
        if (!controller.signal.aborted) setError(e.message)
      })
    return () => controller.abort()
  }, [base, after, request])
  function move(cursor: string) {
    setSelected("")
    setPage(undefined)
    setError("")
    setAfter(cursor)
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
    >
      <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle>OIDC 应用授权</DialogTitle>
        </DialogHeader>
        <Alert>
          <AlertDescription>
            授权记录和权限核对结果不能证明某个令牌或应用会话仍然有效。
          </AlertDescription>
        </Alert>
        <div className="min-h-52 overflow-auto">
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {!page && !error && <div role="status">正在读取授权记录…</div>}
          {page && page.items.length === 0 && (
            <div role="status">暂无授权记录</div>
          )}
          {page && page.items.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>应用</TableHead>
                  <TableHead>原授权范围</TableHead>
                  <TableHead>认证时间</TableHead>
                  <TableHead>到期时间</TableHead>
                  <TableHead>状态</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {page.items.map((item) => (
                  <Fragment key={item.id}>
                    <TableRow>
                      <TableCell>
                        <div className="font-medium">{item.clientName}</div>
                        <div className="text-xs text-muted-foreground">
                          {item.clientId}
                        </div>
                      </TableCell>
                      <TableCell>
                        <span className="break-all whitespace-normal">
                          {item.scopes.join(" ")}
                        </span>
                      </TableCell>
                      <TableCell>
                        <RecordTime value={item.authenticatedAt} />
                      </TableCell>
                      <TableCell>
                        <RecordTime value={item.expiresAt} />
                      </TableCell>
                      <TableCell>
                        <div>{states[item.state]}</div>
                        <Button
                          size="sm"
                          variant="link"
                          aria-expanded={selected === item.id}
                          onClick={() =>
                            setSelected(selected === item.id ? "" : item.id)
                          }
                        >
                          {selected === item.id ? "收起" : "核对 API 权限"}
                        </Button>
                      </TableCell>
                    </TableRow>
                    {selected === item.id && (
                      <TableRow>
                        <TableCell colSpan={5}>
                          <GrantScopeDetails
                            path={
                              base +
                              "/" +
                              encodeURIComponent(item.id) +
                              "/api-scopes"
                            }
                            request={request}
                          />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
        <DialogFooter>
          <Button
            variant="outline"
            disabled={!after || !page}
            onClick={() => move("")}
          >
            返回首页
          </Button>
          <Button
            variant="outline"
            disabled={!page?.nextAfter}
            onClick={() => move(page!.nextAfter!)}
          >
            下一页
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

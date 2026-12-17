import { SignInCheck } from "@/SignInCheck"
import { useState, type ReactNode } from "react"
import { AuthenticationPolicy } from "./AuthenticationPolicy"
import { GroupVisibility } from "./GroupVisibility"
import { ApplicationAdmission } from "./ApplicationAdmission"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel, FieldSet, FieldLegend } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardHeader,
  CardTitle,
  CardContent,
  CardFooter,
} from "@/components/ui/card"
import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
} from "@/components/ui/alert-dialog"
import {
  Table,
  TableHeader,
  TableHead,
  TableBody,
  TableCell,
  TableRow,
} from "@/components/ui/table"
import {
  DirectoryState,
  DirectoryResults,
  RecordIdentifier,
} from "@/components/directory"
import { Link } from "@/navigation"
import { routeURL } from "@/routes"

export type ApplicationView = "oidc-applications" | "saml-service-providers"
export type ApplicationUse = (
  { clientId: string } | { applicationId: string }
) & {
  displayName: string
  ownerOrganizationId: string
  ownerName: string
  enabled: boolean
  policy?: "inherit" | "allow" | "block"
  signInAllowed?: boolean
  memberAdmission?: "selected" | "all"
  use: "included" | "enabled" | "available" | "withdrawn"
}

function applicationID(app: ApplicationUse) {
  return "clientId" in app ? app.clientId : app.applicationId
}

export function ApplicationViews({
  view,
  org,
  used,
}: {
  org: string
  view: ApplicationView
  used: boolean
}) {
  return (
    <nav aria-label="应用视图" className="mb-4 flex gap-2">
      {[false, true].map((isUsed) => (
        <Button
          key={String(isUsed)}
          variant={isUsed === used ? "secondary" : "ghost"}
          nativeButton={false}
          render={
            <Link
              href={routeURL({
                view,
                org,
                used: isUsed,
              })}
              aria-current={isUsed === used ? "page" : undefined}
            />
          }
        >
          {isUsed ? "本组织使用" : "本组织管理"}
        </Button>
      ))}
    </nav>
  )
}

function applicationUseLabel(app: ApplicationUse) {
  if (!app.enabled) return "应用已全局停用"
  switch (app.use) {
    case "included":
      return "clientId" in app
        ? app.policy
          ? "本组织拥有"
          : "系统应用"
        : "注册策略已允许"
    case "enabled":
      return "clientId" in app ? "已接入" : "本组织已启用"
    case "withdrawn":
      return "clientId" in app ? "已解除接入" : "本组织已停止使用"
    case "available":
      return "clientId" in app ? "尚未接入" : "本组织尚未启用"
  }
}

function policyResult(app: ApplicationUse) {
  if (!app.policy && !app.memberAdmission) return ""
  if (!app.enabled) return "当前阻止，应用已全局停用"
  if (!app.policy)
    return app.memberAdmission === "selected"
      ? "仅限所选成员"
      : "所有符合条件的成员"
  const source =
    app.policy === "inherit"
      ? app.use === "included"
        ? "自有应用默认策略"
        : "组织默认策略"
      : "应用单独设置"
  if (!app.signInAllowed) return "当前阻止，来自" + source
  return app.memberAdmission === "selected"
    ? source + "允许，仅限所选成员"
    : "当前允许，来自" + source
}

function SignInPolicyForm({
  app,
  defaultAllowed,
  save,
}: {
  app?: ApplicationUse
  defaultAllowed: boolean
  save: (policy: string) => Promise<void>
}) {
  const initial = app?.policy ?? (defaultAllowed ? "allow" : "block")
  const [value, setValue] = useState<string>(initial)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const blocks =
    value === "block" ||
    (value === "inherit" && app?.use === "enabled" && !defaultAllowed)
  return (
    <form
      className="my-4 grid max-w-xl gap-2"
      onSubmit={async (event) => {
        event.preventDefault()
        setPending(true)
        setError("")
        try {
          await save(value)
        } catch (err) {
          setError(err instanceof Error ? err.message : "保存失败，请重试。")
        } finally {
          setPending(false)
        }
      }}
    >
      <label className="text-sm font-medium" htmlFor="signin-policy">
        {app ? "本组织登录策略" : "已接入外部应用的默认登录策略"}
      </label>
      <div className="flex items-center gap-2">
        <select
          className="h-8 rounded-lg border border-input bg-background px-2.5 text-sm"
          id="signin-policy"
          disabled={pending}
          value={value}
          onChange={(e) => setValue(e.target.value)}
        >
          {app && (
            <option value="inherit">
              {app.use === "included" ? "使用自有应用默认策略" : "使用组织默认"}
            </option>
          )}
          {app?.use !== "included" && <option value="allow">允许使用</option>}
          <option value="block">阻止使用</option>
        </select>
        <Button disabled={pending || value === initial} type="submit">
          {pending ? "正在保存…" : "保存策略"}
        </Button>
      </div>
      <div className="min-h-5 text-sm" aria-live="polite">
        {error ||
          (value !== initial &&
            blocks &&
            (app
              ? "阻止后，本组织成员对此应用的现有授权将被撤销。"
              : "继承默认策略的外部应用将撤销本组织成员的现有授权。"))}
      </div>
    </form>
  )
}

export function ApplicationUses({
  view,
  org,
  items,
  allowEnrolledExternal,
  preview,
  consumerPicker,
  csrf,
  request,
  refresh,
}: {
  view: ApplicationView
  org: { id: string; displayName: string }
  allowEnrolledExternal?: boolean
  items?: ApplicationUse[]
  preview?: ApplicationUse | null
  consumerPicker?: ReactNode
  csrf: string
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  refresh: () => void
}) {
  const [confirm, setConfirm] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const withdrawing = preview?.use === "enabled"
  const enrollmentAction = withdrawing ? "解除接入" : "接入应用"
  async function change(app: ApplicationUse) {
    setPending(true)
    setError("")
    try {
      await request(
        "/api/organizations/" +
          encodeURIComponent(org.id) +
          "/" +
          view +
          "/" +
          encodeURIComponent(applicationID(app)) +
          "/enablement",
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ enabled: !withdrawing }),
        }
      )
      setConfirm(false)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : "操作失败，请刷新后重试。")
    } finally {
      setPending(false)
    }
  }
  const policyForm = (app?: ApplicationUse) =>
    allowEnrolledExternal !== undefined &&
    (!app || app.policy) && (
      <SignInPolicyForm
        key={(app?.policy ?? "") + String(allowEnrolledExternal)}
        app={app}
        defaultAllowed={allowEnrolledExternal}
        save={async (value) => {
          const base = "/api/organizations/" + encodeURIComponent(org.id)
          const path = app
            ? "/oidc-applications/" +
              encodeURIComponent(applicationID(app)) +
              "/sign-in-policy"
            : "/oidc-sign-in-policy"
          await request(base + path, {
            method: "PUT",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrf,
            },
            body: JSON.stringify(
              app
                ? { policy: value }
                : { allowEnrolledExternal: value === "allow" }
            ),
          })
          refresh()
        }}
      />
    )
  if (items)
    return (
      <>
        {policyForm()}
        <DirectoryResults
          count={items.length}
          empty={
            <DirectoryState
              kind="empty"
              title={
                view === "oidc-applications"
                  ? "本组织尚未使用任何 OIDC 应用"
                  : "本组织尚未使用任何 SAML 应用"
              }
            />
          }
        >
          <div className="overflow-hidden rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>应用名称</TableHead>
                  <TableHead>发布组织</TableHead>
                  <TableHead>使用状态</TableHead>
                  {view === "oidc-applications" && (
                    <TableHead>成员登录</TableHead>
                  )}
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((app) => (
                  <TableRow key={applicationID(app)}>
                    <TableCell>{app.displayName}</TableCell>
                    <TableCell>{app.ownerName}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">
                        {applicationUseLabel(app)}
                      </Badge>
                    </TableCell>
                    {view === "oidc-applications" && (
                      <TableCell>
                        {policyResult(app) ||
                          (app.enabled ? "系统策略" : "应用已全局停用")}
                      </TableCell>
                    )}
                    <TableCell className="text-right">
                      <Button
                        variant="link"
                        nativeButton={false}
                        render={
                          <Link
                            href={routeURL({
                              view,
                              org: org.id,
                              join: applicationID(app),
                            })}
                          />
                        }
                      >
                        查看
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </DirectoryResults>
      </>
    )
  if (!preview)
    return (
      <DirectoryState
        kind="empty"
        title={
          consumerPicker
            ? `此应用未对「${org.displayName}」开放`
            : "此应用未对本组织开放，请联系发布组织确认共享设置。"
        }
        action={consumerPicker}
      />
    )
  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>{preview.displayName}</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-3">
          <dt>发布组织</dt>
          <dd>{preview.ownerName}</dd>
          <dt>当前使用组织</dt>
          <dd>
            {org.displayName}{" "}
            <span className="break-all text-muted-foreground">({org.id})</span>
            {consumerPicker && <div className="mt-2">{consumerPicker}</div>}
          </dd>
          <dt>使用状态</dt>
          <dd>{applicationUseLabel(preview)}</dd>
          {(preview.policy || preview.memberAdmission) && (
            <>
              <dt>成员登录</dt>
              <dd>{policyResult(preview)}</dd>
            </>
          )}
        </dl>
        {preview.memberAdmission && (
          <SignInCheck
            key={applicationID(preview) + org.id}
            org={org.id}
            application={applicationID(preview)}
            request={request}
          />
        )}
        {policyForm(preview)}
        {preview.memberAdmission && (
          <ApplicationAdmission
            collection={view}
            key={org.id + "/" + applicationID(preview)}
            base={`/api/organizations/${org.id}`}
            clientId={applicationID(preview)}
            csrf={csrf}
            request={request}
            refresh={refresh}
          />
        )}
        {view === "oidc-applications" && preview.memberAdmission && (
          <GroupVisibility
            key={"visibility/" + org.id + "/" + applicationID(preview)}
            base={"/api/organizations/" + org.id}
            clientId={applicationID(preview)}
            csrf={csrf}
            request={request}
          />
        )}
        {(preview.use === "enabled" || preview.use === "included") &&
          (view === "saml-service-providers" || preview.policy) && (
            <AuthenticationPolicy
              key={org.id + applicationID(preview)}
              base={`/api/organizations/${org.id}`}
              path={`/api/organizations/${org.id}/${view}/${applicationID(preview)}/authentication-policy`}
              owner={preview.ownerOrganizationId === org.id}
              request={request}
              csrf={csrf}
            />
          )}
        {view === "saml-service-providers" &&
          preview.enabled &&
          preview.use === "enabled" && (
            <MemberNameID
              key={org.id + "/" + applicationID(preview)}
              organizationId={org.id}
              applicationId={applicationID(preview)}
              request={request}
              csrf={csrf}
            />
          )}
      </CardContent>
      {(withdrawing || (preview.enabled && preview.use !== "included")) && (
        <CardFooter>
          <Button
            variant={withdrawing ? "outline" : "default"}
            onClick={() => {
              setConfirm(true)
              setError("")
            }}
          >
            {view === "oidc-applications"
              ? enrollmentAction
              : withdrawing
                ? "停止使用"
                : "为本组织启用"}
          </Button>
        </CardFooter>
      )}
      <AlertDialog
        open={confirm}
        onOpenChange={(v) => {
          if (!pending) setConfirm(v)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {view === "oidc-applications"
                ? enrollmentAction
                : withdrawing
                  ? "停止使用应用"
                  : "为本组织启用应用"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {withdrawing
                ? view === "saml-service-providers"
                  ? `「${org.displayName}」的成员将无法发起新的应用登录。应用内已有会话由应用管理。`
                  : `「${org.displayName}」的成员将无法登录或续期，其现有授权会被撤销。解除接入将清除成员范围，重新接入时默认允许所有符合条件的成员。其他组织可继续使用。`
                : allowEnrolledExternal === false
                  ? "接入后将继承本组织的默认阻止策略。"
                  : `允许「${org.displayName}」的成员登录「${preview.displayName}」。`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <AlertDialogFooter>
            <Button
              variant="outline"
              disabled={pending}
              onClick={() => setConfirm(false)}
            >
              取消
            </Button>
            <Button
              variant={withdrawing ? "destructive" : "default"}
              disabled={pending}
              onClick={() => change(preview)}
            >
              {pending
                ? "正在处理…"
                : view === "oidc-applications"
                  ? enrollmentAction
                  : withdrawing
                    ? "确认停止使用"
                    : "确认启用"}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

type NameIDResult = { displayName: string; value: string; nameIdFormat: string }

function MemberNameID({
  organizationId,
  applicationId,
  csrf,
  request,
}: {
  organizationId: string
  applicationId: string
  csrf: string
  request: <T>(path: string, init?: RequestInit) => Promise<T>
}) {
  const [member, setMember] = useState("")
  const [result, setResult] = useState<NameIDResult>()
  const [error, setError] = useState("")
  const [pending, setPending] = useState(false)
  async function lookup(allocate: boolean) {
    if (pending) return
    const id = member.trim()
    if (!id || id === "." || id === "..") {
      setError("请填写完整的本组织成员 ID。")
      return
    }
    const path =
      "/api/organizations/" +
      encodeURIComponent(organizationId) +
      "/saml-application-uses/" +
      encodeURIComponent(applicationId) +
      "/name-ids/" +
      encodeURIComponent(id)
    setPending(true)
    setError("")
    try {
      if (allocate && result) {
        const mapping = await request<
          Pick<NameIDResult, "value" | "nameIdFormat">
        >(path, {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: "{}",
        })
        setResult({ ...result, ...mapping })
      } else {
        setResult(await request<NameIDResult>(path))
      }
    } catch (err) {
      setResult(undefined)
      setError(
        err instanceof Error && "status" in err && err.status === 404
          ? "请检查本组织成员 ID、登录资格和应用启用状态。"
          : err instanceof Error
            ? err.message
            : "操作失败，请重新查询。"
      )
    } finally {
      setPending(false)
    }
  }
  return (
    <form
      className="mt-5 border-t pt-4"
      onSubmit={(event) => {
        event.preventDefault()
        void lookup(false)
      }}
    >
      <FieldSet className="gap-2">
        <FieldLegend>成员 NameID</FieldLegend>
        <Field>
          <FieldLabel htmlFor="saml-member-id">本组织成员 ID</FieldLabel>
          <div className="flex items-center gap-2">
            <Input
              id="saml-member-id"
              value={member}
              readOnly={pending}
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => {
                setMember(event.target.value)
                setResult(undefined)
                setError("")
              }}
            />
            <Button
              type="submit"
              variant="outline"
              disabled={pending || !member.trim()}
            >
              查询
            </Button>
          </div>
        </Field>
        <div role="status" className="min-h-5 text-sm">
          {error && <span className="text-destructive">{error}</span>}
          {result && (
            <p className="break-all">
              {result.displayName} · {result.nameIdFormat} ·{" "}
              {result.value ? "已分配" : "未分配"}
            </p>
          )}
        </div>
        {result &&
          (result.value ? (
            <RecordIdentifier
              key={result.value}
              label="NameID"
              value={result.value}
            />
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm">分配后不可更改或转让。</span>
              <Button
                type="button"
                disabled={pending}
                onClick={() => void lookup(true)}
              >
                预分配 NameID
              </Button>
            </div>
          ))}
      </FieldSet>
    </form>
  )
}

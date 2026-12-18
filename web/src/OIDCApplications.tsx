import { LogoutDestinations } from "@/LogoutDestinations"
import { SignInCheck } from "@/SignInCheck"
import { useState, type FormEvent } from "react"
import { routeURL } from "@/routes"
import { Plus } from "lucide-react"
import {
  DirectoryResults,
  DirectoryState,
  RecordIdentifier,
} from "@/components/directory"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import {
  evidencePolicyError,
  isExactApplicationURL,
  isLoginRedirectAllowed,
  renewalLabels,
  renewalMode,
} from "@/oidc-application-policy"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"

export type OIDCApplication = {
  clientId: string
  displayName: string
  ownerOrganizationId: string
  audience?: "ownerOnly" | "enrollable"
  clientCredentials?: boolean
  redirectUris: string[]
  postLogoutRedirectUris?: string[]
  backchannelLogoutUri?: string
  backchannelLogoutSessionRequired?: boolean
  accountReturnUris: string[] | null
  preauthorized: boolean
  subjectKind: "member" | "factor"
  evidenceScope?: string
  evidenceAudience?: string
  refresh: boolean
  sessionRefresh?: boolean
  grantIdleMinutes?: number
  grantMaxAgeMinutes?: number
  enabled: boolean
  system: boolean
  revision: number
}

export type OIDCApplicationDirectory = {
  items: OIDCApplication[]
  issuer: string
  allowLoopbackHttpForOtherUrls: boolean
  allowLoopbackHttpRegistration: boolean
  organizations: Organization[]
}

type Organization = { id: string; displayName: string }
type Mutation = { application: OIDCApplication; clientSecret?: string }
type Request = <T>(path: string, init?: RequestInit) => Promise<T>
type Panel =
  | { kind: "create" }
  | {
      kind: "detail" | "edit" | "rotate" | "toggle"
      application: OIDCApplication
    }
  | { kind: "secret"; application: OIDCApplication; secret: string }

const dialogClass = "max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl"

function ApplicationStatus({ application }: { application: OIDCApplication }) {
  return (
    <Badge variant={application.enabled ? "secondary" : "outline"}>
      {application.enabled ? "已启用" : "已停用"}
    </Badge>
  )
}

export function OIDCApplications({
  directory,
  ownerId,
  platform,
  csrf,
  request,
  onComplete,
}: {
  directory: OIDCApplicationDirectory
  ownerId: string
  platform: boolean
  csrf: string
  request: Request
  onComplete: (application: OIDCApplication) => void
}) {
  const { organizations } = directory
  const [panel, setPanel] = useState<Panel>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const organizationName = (id?: string) =>
    id
      ? (organizations.find((organization) => organization.id === id)?.displayName ??
        id)
      : "所有组织"
  const open = (next?: Panel) => {
    setError("")
    setPanel(next)
  }
  const close = (show: boolean) => {
    if (!show && !pending) open()
  }
  const mutate = async (path: string, method: string, body: object) => {
    setPending(true)
    setError("")
    try {
      const result = await request<Mutation>(path, {
        method,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(body),
      })
      onComplete(result.application)
      open(
        result.clientSecret
          ? {
              kind: "secret",
              application: result.application,
              secret: result.clientSecret,
            }
          : { kind: "detail", application: result.application }
      )
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : "操作失败，请重试。"
      )
    } finally {
      setPending(false)
    }
  }
  const application =
    panel && "application" in panel ? panel.application : undefined
  const scoped = !application || !platform
  const endpoint =
    scoped && ownerId
      ? `/api/organizations/${encodeURIComponent(ownerId)}/oidc-applications`
      : "/api/oidc-applications"
  const applicationPath = application
    ? `${endpoint}/${encodeURIComponent(application.clientId)}`
    : endpoint
  const confirmation = panel?.kind === "rotate" || panel?.kind === "toggle"
  const rotating = panel?.kind === "rotate"
  const action = rotating
    ? "轮换密钥"
    : application?.enabled
      ? "停用应用"
      : "启用应用"
  const audienceName = (app: OIDCApplication) =>
    app.system
      ? "所有组织"
      : app.subjectKind === "factor"
        ? "认证因子"
        : app.audience === "enrollable"
          ? "允许其他组织接入"
          : "仅本组织"

  return (
    <section aria-label="OIDC 应用列表">
      <div className="flex flex-wrap justify-end gap-2 pb-4">
        {platform && <LogoutDestinations request={request} csrf={csrf} />}
        <Button onClick={() => open({ kind: "create" })}>
          <Plus data-icon="inline-start" />
          添加 OIDC 应用
        </Button>
      </div>
      <div className="overflow-hidden rounded-md border">
        <DirectoryResults
          count={directory.items.length}
          empty={<DirectoryState kind="empty" title="尚未配置 OIDC 应用" />}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>应用名称</TableHead>
                <TableHead>客户端 ID</TableHead>
                <TableHead>开放范围</TableHead>
                <TableHead>状态</TableHead>
                <TableHead className="w-0 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {directory.items.map((item) => (
                <TableRow key={item.clientId}>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        className="max-w-56 truncate text-left font-medium hover:underline"
                        title={item.displayName}
                        onClick={() =>
                          open({ kind: "detail", application: item })
                        }
                      >
                        {item.displayName}
                      </button>
                      {item.system && <Badge variant="outline">系统应用</Badge>}
                    </div>
                  </TableCell>
                  <TableCell>{item.clientId}</TableCell>
                  <TableCell>{audienceName(item)}</TableCell>
                  <TableCell>
                    <ApplicationStatus application={item} />
                  </TableCell>
                  <TableCell className="w-0 text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-label={`查看 ${item.displayName}`}
                      onClick={() =>
                        open({ kind: "detail", application: item })
                      }
                    >
                      查看
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DirectoryResults>
      </div>
      {(panel?.kind === "create" || panel?.kind === "edit") && (
        <ApplicationForm
          key={application?.clientId ?? "create"}
          application={application}
          fixedOrganization={
            application
              ? organizationName(application.ownerOrganizationId)
              : ownerId
                ? organizationName(ownerId)
                : undefined
          }
          platform={platform}
          allowLoopbackHttpForOtherUrls={directory.allowLoopbackHttpForOtherUrls}
          allowLoopbackHttpRegistration={directory.allowLoopbackHttpRegistration}
          pending={pending}
          error={error}
          onClose={() =>
            open(application ? { kind: "detail", application } : undefined)
          }
          onSave={(values) =>
            mutate(applicationPath, application ? "PATCH" : "POST", {
              ...values,
              ...(application
                ? { expectedRevision: application.revision }
                : {}),
            })
          }
        />
      )}
      {panel?.kind === "detail" && (
        <Dialog open onOpenChange={close}>
          <DialogContent className={dialogClass}>
            <DialogHeader>
              <DialogTitle className="pr-8">
                {panel.application.displayName}
              </DialogTitle>
              <div className="flex gap-2">
                <ApplicationStatus application={panel.application} />
                {panel.application.system && (
                  <Badge variant="outline">系统应用</Badge>
                )}
              </div>
            </DialogHeader>
            <FieldGroup className="gap-4">
              {!panel.application.system &&
                panel.application.subjectKind === "member" &&
                panel.application.redirectUris.length > 0 &&
                panel.application.ownerOrganizationId && (
                  <SignInCheck
                    org={panel.application.ownerOrganizationId}
                    application={panel.application.clientId}
                    request={request}
                  />
                )}
              <CopyField label="客户端 ID" value={panel.application.clientId} />
              <CopyField
                label="Discovery 地址"
                value={`${directory.issuer}/.well-known/openid-configuration`}
              />
              <div className="grid grid-cols-2 gap-4">
                <ReadField
                  label="归属组织"
                  value={organizationName(
                    panel.application.ownerOrganizationId
                  )}
                />
                <ReadField
                  label="开放范围"
                  value={audienceName(panel.application)}
                />
              </div>
              {panel.application.audience === "enrollable" && (
                <CopyField
                  label="接入链接"
                  value={
                    new URL(
                      routeURL({
                        view: "oidc-applications",
                        join: panel.application.clientId,
                      }),
                      window.location.origin
                    ).href
                  }
                />
              )}
              <ReadField
                label="令牌续期"
                value={renewalLabels[renewalMode(panel.application)]}
              />
              {panel.application.redirectUris.length > 0 && (
                <div className="grid gap-4 sm:grid-cols-2">
                  <ReadField
                    label="授权空闲时限"
                    value={
                      panel.application.grantIdleMinutes
                        ? `${panel.application.grantIdleMinutes} 分钟`
                        : "默认（7 天）"
                    }
                  />
                  <ReadField
                    label="授权最长时限（自认证起）"
                    value={
                      panel.application.grantMaxAgeMinutes
                        ? `${panel.application.grantMaxAgeMinutes} 分钟`
                        : "默认（365 天）"
                    }
                  />
                </div>
              )}
              <ReadField
                label="身份类型"
                value={
                  panel.application.subjectKind === "member"
                    ? "组织成员"
                    : "认证因子"
                }
              />
              <ReadField
                label="用户授权确认"
                value={
                  panel.application.preauthorized ? "跳过确认" : "需要确认"
                }
              />
              {panel.application.evidenceScope && (
                <ReadField
                  label="身份凭据范围"
                  value={panel.application.evidenceScope}
                />
              )}
              {panel.application.evidenceAudience && (
                <CopyField
                  label="身份凭据接收方"
                  value={panel.application.evidenceAudience}
                />
              )}
              <URIFields
                label="账号绑定后返回地址"
                values={panel.application.accountReturnUris ?? []}
              />
              <URIFields
                label="登录回调地址"
                values={panel.application.redirectUris ?? []}
              />
              <URIFields
                label="退出后跳转地址"
                values={panel.application.postLogoutRedirectUris ?? []}
              />
              {panel.application.backchannelLogoutUri && (
                <>
                  <CopyField label="后通道登出地址" value={panel.application.backchannelLogoutUri} />
                  <ReadField label="要求会话标识" value={panel.application.backchannelLogoutSessionRequired ? "是" : "否"} />
                </>
              )}
            </FieldGroup>
            {!panel.application.system &&
              (platform ||
                (panel.application.subjectKind === "member" &&
                  panel.application.ownerOrganizationId === ownerId)) && (
                <DialogFooter className="sm:justify-between">
                  <Button
                    variant={
                      panel.application.enabled ? "destructive" : "outline"
                    }
                    onClick={() =>
                      open({ kind: "toggle", application: panel.application })
                    }
                  >
                    {panel.application.enabled ? "停用应用" : "启用应用"}
                  </Button>
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button
                      variant="outline"
                      onClick={() =>
                        open({ kind: "rotate", application: panel.application })
                      }
                    >
                      轮换密钥
                    </Button>
                    <Button
                      onClick={() =>
                        open({ kind: "edit", application: panel.application })
                      }
                    >
                      编辑应用
                    </Button>
                  </div>
                </DialogFooter>
              )}
          </DialogContent>
        </Dialog>
      )}
      {confirmation && application && (
        <AlertDialog open onOpenChange={close}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{action}</AlertDialogTitle>
              <AlertDialogDescription>
                {rotating
                  ? `「${application.displayName}」的旧密钥会立即失效。生成后请更新应用服务端的配置。`
                  : application.enabled
                    ? `停用「${application.displayName}」会阻止所有组织的新登录和续期，并撤销它们在 MemberID 的现有授权。`
                    : `启用「${application.displayName}」后，允许登录的成员可以重新授权。`}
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
                onClick={() => open({ kind: "detail", application })}
              >
                取消
              </Button>
              <Button
                variant={
                  rotating || application.enabled ? "destructive" : "default"
                }
                disabled={pending}
                onClick={() =>
                  rotating
                    ? mutate(`${applicationPath}/rotate-secret`, "POST", {
                        expectedRevision: application.revision,
                      })
                    : mutate(applicationPath, "PATCH", {
                        enabled: !application.enabled,
                        expectedRevision: application.revision,
                      })
                }
              >
                {pending ? "正在处理…" : action}
              </Button>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
      {panel?.kind === "secret" && (
        <Dialog open onOpenChange={close}>
          <DialogContent className={dialogClass}>
            <DialogHeader>
              <DialogTitle>保存客户端密钥</DialogTitle>
              <DialogDescription>
                密钥只显示这一次。请复制并保存在应用服务端。
              </DialogDescription>
            </DialogHeader>
            <CopyField label="客户端 ID" value={panel.application.clientId} />
            <CopyField label="客户端密钥" value={panel.secret} />
            <DialogFooter>
              <Button
                onClick={() =>
                  open({ kind: "detail", application: panel.application })
                }
              >
                完成
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </section>
  )
}

function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-sm font-medium">{label}</span>
      <RecordIdentifier label={label} value={value} />
    </div>
  )
}

function ReadField({ label, value }: { label: string; value: string }) {
  return (
    <Field>
      <FieldLabel htmlFor={`oidc-read-${label}`}>{label}</FieldLabel>
      <Input id={`oidc-read-${label}`} value={value} disabled />
    </Field>
  )
}

function URIFields({ label, values }: { label: string; values: string[] }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="text-sm font-medium">{label}</span>
      {values.length ? (
        values.map((value, index) => (
          <RecordIdentifier
            key={value}
            label={values.length > 1 ? `${label} ${index + 1}` : label}
            value={value}
          />
        ))
      ) : (
        <span className="text-sm text-muted-foreground">未配置</span>
      )}
    </div>
  )
}

function ApplicationForm({
  application,
  fixedOrganization,
  platform,
  allowLoopbackHttpForOtherUrls,
  allowLoopbackHttpRegistration,
  pending,
  error,
  onClose,
  onSave,
}: {
  application?: OIDCApplication
  fixedOrganization?: string
  platform: boolean
  allowLoopbackHttpForOtherUrls: boolean
  allowLoopbackHttpRegistration: boolean
  pending: boolean
  error: string
  onClose: () => void
  onSave: (input: object) => void
}) {
  const [clientCredentials, setClientCredentials] = useState(application?.clientCredentials ?? false)
  const renewal = renewalMode(application ?? {})
  const [preauthorized, setPreauthorized] = useState(
    application?.preauthorized ?? false
  )
  const [requireSession, setRequireSession] = useState(application?.backchannelLogoutSessionRequired ?? false)
  const [validationError, setValidationError] = useState("")
  const memberPolicy =
    platform && (!application || application.subjectKind === "member")
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const field = (name: string) => String(form.get(name) ?? "").trim()
    const uris = (name: string) =>
      field(name)
        .split(/\r?\n/)
        .map((value) => value.trim())
        .filter(Boolean)
    const redirectUris = uris("redirectUris")
    if (!redirectUris.length && field("renewal") !== "disabled") {
      setValidationError("启用令牌续期需要登录回调地址。")
      return
    }
    const grantIdleMinutes = Number(field("grantIdleMinutes"))
    const grantMaxAgeMinutes = Number(field("grantMaxAgeMinutes"))
    if (!redirectUris.length && (grantIdleMinutes || grantMaxAgeMinutes)) {
      setValidationError("设置授权时限需要登录回调地址。")
      return
    }
    const postLogoutRedirectUris = uris("postLogoutRedirectUris")
    const accountReturnUris = uris("accountReturnUris")
    const backchannelLogoutUri = field("backchannelLogoutUri")
    if (backchannelLogoutUri && (!redirectUris.length || !isExactApplicationURL(backchannelLogoutUri, false))) {
      setValidationError("后通道登出需要登录回调和完整的 HTTPS 登出地址。")
      return
    }
    if (
      (!redirectUris.length && !clientCredentials) ||
      redirectUris.some(
        (value) =>
          !isLoginRedirectAllowed(
            value,
            application?.redirectUris ?? [],
            allowLoopbackHttpRegistration
          )
      )
    ) {
      setValidationError(
        allowLoopbackHttpRegistration
          ? "登录回调须使用完整的 HTTPS 地址或本机回环 HTTP 地址。"
          : "新增登录回调须使用完整的 HTTPS 地址。"
      )
      return
    }
    if (
      [...postLogoutRedirectUris, ...accountReturnUris].some(
        (value) => !isExactApplicationURL(value, allowLoopbackHttpForOtherUrls)
      )
    ) {
      setValidationError(
        allowLoopbackHttpForOtherUrls
          ? "登出和账户返回地址须使用完整的 HTTPS 地址或 127.0.0.1 的 HTTP 地址。"
          : "登出和账户返回地址须使用完整的 HTTPS 地址。"
      )
      return
    }
    const evidenceScope = field("evidenceScope")
    const evidenceAudience = field("evidenceAudience")
    const policyError = evidencePolicyError(
      evidenceScope,
      evidenceAudience,
      allowLoopbackHttpForOtherUrls
    )
    if (policyError) {
      setValidationError(policyError)
      return
    }
    setValidationError("")
    onSave({
      displayName: field("displayName"),
      ...(!application || application.audience
        ? { audience: field("audience") }
        : {}),
      clientCredentials,
      grantIdleMinutes,
      grantMaxAgeMinutes,
      redirectUris,
      postLogoutRedirectUris,
      backchannelLogoutUri,
      backchannelLogoutSessionRequired: Boolean(backchannelLogoutUri && requireSession),
      accountReturnUris,
      ...(memberPolicy ? { evidenceScope, evidenceAudience } : {}),
      ...(platform ? { preauthorized } : {}),
      refresh: field("renewal") === "offline",
      sessionRefresh: field("renewal") === "session",
    })
  }
  const feedback = validationError || error

  return (
    <Dialog
      open
      onOpenChange={(show) => {
        if (!show && !pending) onClose()
      }}
    >
      <DialogContent className={dialogClass}>
        <DialogHeader>
          <DialogTitle>
            {application ? "编辑 OIDC 应用" : "添加 OIDC 应用"}
          </DialogTitle>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-4">
          <FieldGroup className="gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="oidc-name">应用名称</FieldLabel>
                <Input
                  id="oidc-name"
                  name="displayName"
                  defaultValue={application?.displayName}
                  maxLength={128}
                  required
                />
              </Field>
              {application && (
                <CopyField label="客户端 ID" value={application.clientId} />
              )}
            </div>
            <ReadField
              label="所属组织"
              value={fixedOrganization ?? "系统组织"}
            />
            {(!application || application.audience) && (
              <Field>
                <FieldLabel htmlFor="oidc-audience">开放范围</FieldLabel>
                <select
                  id="oidc-audience"
                  name="audience"
                  defaultValue={application?.audience ?? "ownerOnly"}
                  className="h-8 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
                >
                  <option value="ownerOnly">仅本组织</option>
                  <option value="enrollable">允许其他组织接入</option>
                </select>
                {application?.audience === "enrollable" && (
                  <p>改为仅本组织会解除所有外部接入，并撤销相应授权。</p>
                )}
              </Field>
            )}
            <Field orientation="horizontal">
              <Checkbox id="oidc-client-credentials" checked={clientCredentials} onCheckedChange={setClientCredentials} />
              <FieldLabel htmlFor="oidc-client-credentials">启用客户端凭据授权（Client Credentials）</FieldLabel>
            </Field>
            <Field>
              <FieldLabel htmlFor="oidc-redirects">登录回调地址</FieldLabel>
              <Textarea
                id="oidc-redirects"
                name="redirectUris"
                rows={2}
                placeholder="https://app.example.com/auth/callback"
                defaultValue={application?.redirectUris?.join("\n")}
                required={!clientCredentials}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="oidc-logout">
                退出后跳转地址（可选）
              </FieldLabel>
              <Textarea
                id="oidc-logout"
                name="postLogoutRedirectUris"
                rows={2}
                placeholder="https://app.example.com/"
                defaultValue={application?.postLogoutRedirectUris?.join("\n")}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="oidc-backchannel">后通道登出地址（可选）</FieldLabel>
              <Input id="oidc-backchannel" name="backchannelLogoutUri" type="url" maxLength={2048}
                defaultValue={application?.backchannelLogoutUri} placeholder="https://app.example.com/logout" />
            </Field>
            <Field orientation="horizontal">
              <Checkbox id="oidc-require-session" checked={requireSession} onCheckedChange={setRequireSession} />
              <FieldLabel htmlFor="oidc-require-session">要求后通道登出包含会话标识（sid）</FieldLabel>
            </Field>
            <Field>
              <FieldLabel htmlFor="oidc-account-return">
                账号绑定后返回地址（可选）
              </FieldLabel>
              <Textarea
                id="oidc-account-return"
                name="accountReturnUris"
                rows={2}
                defaultValue={application?.accountReturnUris?.join("\n")}
              />
            </Field>
            {memberPolicy && (
              <div className="grid gap-3">
                <Field>
                  <FieldLabel htmlFor="oidc-evidence-scope">
                    身份凭据范围（可选）
                  </FieldLabel>
                  <Input
                    id="oidc-evidence-scope"
                    name="evidenceScope"
                    maxLength={128}
                    defaultValue={application?.evidenceScope}
                    placeholder="member:evidence"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="oidc-evidence-audience">
                    身份凭据接收方（资源 URL）
                  </FieldLabel>
                  <Input
                    id="oidc-evidence-audience"
                    name="evidenceAudience"
                    defaultValue={application?.evidenceAudience}
                    placeholder="https://api.example.com"
                    aria-describedby="oidc-evidence-disclosure"
                  />
                  <FieldDescription id="oidc-evidence-disclosure">
                    应用请求此范围时，发给该资源的访问令牌将包含组织、成员和绑定
                    ID，以及认证因子的 ID、类型、认证方式、认证时间和到期时间。
                  </FieldDescription>
                </Field>
              </div>
            )}
            {platform && (
              <Field orientation="horizontal">
                <Checkbox
                  id="oidc-preauthorized"
                  checked={preauthorized}
                  onCheckedChange={setPreauthorized}
                />
                <FieldLabel htmlFor="oidc-preauthorized">
                  跳过用户授权确认
                </FieldLabel>
              </Field>
            )}
            {platform && preauthorized && (
              <Alert>
                <AlertDescription>
                  此应用可在用户完成认证后接收请求的身份信息，无需再次确认授权。应用明确要求确认时仍需用户确认。
                </AlertDescription>
              </Alert>
            )}
            <Field>
              <FieldLabel htmlFor="oidc-refresh">令牌续期</FieldLabel>
              <select
                id="oidc-refresh"
                name="renewal"
                defaultValue={renewal}
                className="h-8 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
              >
                <option value="disabled">{renewalLabels.disabled}</option>
                {application?.subjectKind !== "factor" && (
                  <option value="session">{renewalLabels.session}</option>
                )}
                <option value="offline">{renewalLabels.offline}</option>
              </select>
            </Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="oidc-grant-idle">
                  授权空闲时限（分钟）
                </FieldLabel>
                <Input
                  id="oidc-grant-idle"
                  name="grantIdleMinutes"
                  type="number"
                  min={6}
                  max={10080}
                  placeholder="默认 10080"
                  defaultValue={application?.grantIdleMinutes}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="oidc-grant-age">
                  自认证起最长授权（分钟）
                </FieldLabel>
                <Input
                  id="oidc-grant-age"
                  name="grantMaxAgeMinutes"
                  type="number"
                  min={6}
                  max={525600}
                  placeholder="默认 525600"
                  defaultValue={application?.grantMaxAgeMinutes}
                />
              </Field>
            </div>
            {application && (
              <FieldDescription>
                {renewal === "disabled"
                  ? "修改任一时限会撤销此应用已有的用户授权，需要重新授权。"
                  : "更改续期方式或修改任一时限会撤销此应用已有的用户授权，需要重新授权。"}
              </FieldDescription>
            )}
          </FieldGroup>
          <div className="form-feedback" role="status" aria-live="polite">
            {feedback && (
              <Alert variant="destructive">
                <AlertDescription>{feedback}</AlertDescription>
              </Alert>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={pending}
              onClick={onClose}
            >
              取消
            </Button>
            <Button type="submit" disabled={pending}>
              {pending ? "正在保存…" : application ? "保存" : "创建应用"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

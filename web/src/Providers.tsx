import { useState, type FormEvent } from "react"
import {
  ImpactRequired,
  describeImpact,
  impactHeader,
  type AdministratorImpact,
} from "@/administrator-impact"
import { Plus } from "lucide-react"
import { DirectoryAccess, FeishuDirectoryCheck } from "./DirectoryAccess"
import { DingTalkDirectoryCheck } from "./DingTalkDirectoryCheck"
import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  DirectoryResults,
  DirectoryState,
  RecordIdentifier,
  RecordTime,
} from "@/components/directory"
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
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"

const usernameSources = [
  { value: "none", label: "不自动分配" },
  { value: "jobNumber", label: "工号" },
  { value: "email", label: "员工邮箱前缀" },
  { value: "enterpriseEmail", label: "企业邮箱前缀" },
]
type Kind = "dingtalk" | "feishu"
type Provider = {
  id: string
  type: Kind
  displayName: string
  tenantId: string
  clientId: string
  enabled: boolean
  autoCreateMembers: boolean
  autoReactivateMembers: boolean
  usernameSource: string
  rejectMissingUsername: boolean
  authorizationStatus: string
  revision: number
  createdAt: string
}

export type ProviderDirectory = {
  items: Provider[]
  dingTalkCallback: string
  feishuCallback: string
  dingTalkLinkCallback: string
  feishuLinkCallback: string
}

const names = { dingtalk: "钉钉", feishu: "飞书" }
const providerTypes: { value: Kind; label: string }[] = [
  { value: "feishu", label: names.feishu },
  { value: "dingtalk", label: names.dingtalk },
]

export function Providers({
  directory,
  selectedId,
  enabled,
  base,
  csrf,
  system,
  save,
  onComplete,
}: {
  directory: ProviderDirectory
  selectedId?: string
  enabled: boolean
  base: string
  csrf: string
  system: boolean
  save: (path: string, init: RequestInit) => Promise<unknown>
  onComplete: () => void
}) {
  const [editing, setEditing] = useState<Provider | "new">()
  const [viewing, setViewing] = useState<Provider | undefined>(() =>
    directory.items.find((item) => item.id === selectedId)
  )
  return (
    <section aria-label="身份源列表">
      {directory.items.length > 0 && (
        <div className="flex items-center justify-end pb-4">
          <Button disabled={!enabled} onClick={() => setEditing("new")}>
            <Plus data-icon="inline-start" />
            添加身份源
          </Button>
        </div>
      )}
      <div className="overflow-hidden rounded-md border">
        <DirectoryResults
          count={directory.items.length}
          empty={
            <DirectoryState
              kind="empty"
              title="尚未配置身份源"
              action={
                enabled && (
                  <Button onClick={() => setEditing("new")}>
                    <Plus data-icon="inline-start" />
                    添加身份源
                  </Button>
                )
              }
            />
          }
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>显示名称</TableHead>
                <TableHead>类型</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>创建时间</TableHead>
                <TableHead className="w-0 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {directory.items.map((item) => (
                <TableRow key={item.id}>
                  <TableCell>
                    <button
                      type="button"
                      className="block max-w-64 truncate text-left font-medium hover:underline"
                      title={item.displayName}
                      onClick={() => setViewing(item)}
                    >
                      {item.displayName}
                    </button>
                  </TableCell>
                  <TableCell>{names[item.type]}</TableCell>
                  <TableCell>
                    {!item.enabled
                      ? "已停用"
                      : item.authorizationStatus === "revoked"
                        ? "已撤权"
                        : "已启用"}
                  </TableCell>
                  <TableCell>
                    <RecordTime value={item.createdAt} />
                  </TableCell>
                  <TableCell className="w-0 text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={!enabled}
                      aria-label={`编辑身份源 ${item.displayName}`}
                      onClick={() => setEditing(item)}
                    >
                      编辑
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DirectoryResults>
      </div>
      {directory.items.length > 0 && (
        <div className="py-4 text-sm text-muted-foreground">
          {directory.items.length} 个身份源
        </div>
      )}
      {viewing && (
        <Dialog
          open
          onOpenChange={(open) => {
            if (!open) setViewing(undefined)
          }}
        >
          <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>身份源详情</DialogTitle>
              <DialogDescription className="wrap-anywhere">
                {viewing.displayName}
              </DialogDescription>
            </DialogHeader>
            <dl>
              <dt>类型</dt>
              <dd>{names[viewing.type]}</dd>
              {!system && (
                <>
                  <dt>首次登录时自动创建成员</dt>
                  <dd>{viewing.autoCreateMembers ? "已开启" : "已关闭"}</dd>
                  <dt>新成员的登录用户名</dt>
                  <dd>
                    {
                      usernameSources.find(
                        (s) => s.value === viewing.usernameSource
                      )?.label
                    }
                  </dd>
                  {viewing.usernameSource !== "none" && (
                    <>
                      <dt>无法分配用户名时</dt>
                      <dd>
                        {viewing.rejectMissingUsername
                          ? "拒绝创建成员"
                          : "创建成员，用户名留空"}
                      </dd>
                    </>
                  )}
                </>
              )}
              <dt>复职核实后自动解除离职限制</dt>
              <dd>{viewing.autoReactivateMembers ? "已开启" : "已关闭"}</dd>
              <dt>应用 ID</dt>
              <dd>
                <RecordIdentifier value={viewing.clientId} label="应用 ID" />
              </dd>
              <dt>{viewing.type === "feishu" ? "租户标识" : "组织标识"}</dt>
              <dd>
                <RecordIdentifier
                  value={viewing.tenantId}
                  label={viewing.type === "feishu" ? "租户标识" : "组织标识"}
                />
              </dd>
            </dl>
            <ProviderSetup directory={directory} kind={viewing.type} />
            <ProviderCheck
              key={viewing.id}
              item={viewing}
              base={base}
              csrf={csrf}
              save={save}
            />
            {enabled &&
              !system &&
              viewing.type === "dingtalk" &&
              viewing.enabled &&
              viewing.authorizationStatus === "active" && (
                <DingTalkDirectoryCheck
                  key={`directory-${viewing.id}`}
                  path={`${base}/providers/dingtalk/${encodeURIComponent(viewing.id)}/directory-check`}
                  csrf={csrf}
                  request={save}
                />
              )}
            {enabled &&
              !system &&
              viewing.type === "feishu" &&
              viewing.enabled &&
              viewing.authorizationStatus === "active" && (
                <FeishuDirectoryCheck
                  key={viewing.id + "-check"}
                  path={
                    base +
                    "/providers/feishu/" +
                    encodeURIComponent(viewing.id) +
                    "/directory-check"
                  }
                  csrf={csrf}
                  request={save}
                />
              )}
            {enabled && !system && (
              <DirectoryAccess
                key={viewing.id + "-access"}
                path={base}
                providerId={viewing.id}
                csrf={csrf}
                request={save}
              />
            )}
            {enabled && (
              <DeleteProvider
                item={viewing}
                base={base}
                csrf={csrf}
                request={save}
                onDeleted={() => {
                  setViewing(undefined)
                  onComplete()
                }}
              />
            )}
          </DialogContent>
        </Dialog>
      )}
      {editing && (
        <ProviderDialog
          directory={directory}
          item={editing === "new" ? undefined : editing}
          system={system}
          base={base}
          csrf={csrf}
          save={save}
          onClose={() => setEditing(undefined)}
          onComplete={() => {
            setEditing(undefined)
            onComplete()
          }}
        />
      )}
    </section>
  )
}

type DeletionImpact = AdministratorImpact & {
  organizationName: string
  organizationId: string
  displayName: string
  providerId: string
  revision: number
  losingLastSignIn: number
}

function DeleteProvider({
  item,
  base,
  csrf,
  request,
  onDeleted,
}: {
  item: Provider
  base: string
  csrf: string
  request: (path: string, init: RequestInit) => Promise<unknown>
  onDeleted: () => void
}) {
  const [impact, setImpact] = useState<DeletionImpact>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const path =
    base + "/providers/" + item.type + "/" + encodeURIComponent(item.id)
  async function handleDelete() {
    setPending(true)
    setError("")
    try {
      if (!impact) {
        setImpact(
          (await request(path + "/deletion-impact", {
            method: "GET",
          })) as DeletionImpact
        )
        return
      }
      await request(path, {
        method: "DELETE",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          ...impactHeader(impact),
        },
        body: JSON.stringify({
          expectedRevision: impact.revision,
          affectedMembers: impact.affectedMembers,
          losingLastSignIn: impact.losingLastSignIn,
        }),
      })
      onDeleted()
    } catch (err) {
      setImpact(undefined)
      setError(
        err instanceof Error ? err.message : "删除失败，请重新查看影响。"
      )
    } finally {
      setPending(false)
    }
  }
  return (
    <section aria-label="删除身份源" className="grid gap-2 border-t pt-4">
      {impact && (
        <div role="alert" className="grid gap-1 text-sm">
          <p>
            从「{impact.organizationName}」永久删除「{impact.displayName}」？
          </p>
          <p>
            {describeImpact(impact)}其中 {impact.losingLastSignIn}{" "}
            名将无法登录。
          </p>
          {!!impact.managedMembers && (
            <p>
              由该身份源管理的 {impact.managedMembers} 名成员将转为 MemberID
              自管并保持封禁，需管理员手动解除。
            </p>
          )}
          <p>此身份源保存的凭据将被清除，通过它登录的会话和授权将被撤销。</p>
        </div>
      )}
      <div className="flex gap-2">
        {impact && (
          <Button
            variant="outline"
            disabled={pending}
            onClick={() => setImpact(undefined)}
          >
            取消
          </Button>
        )}
        <Button
          variant={impact ? "destructive" : "outline"}
          disabled={pending}
          onClick={handleDelete}
        >
          {impact ? "确认永久删除" : "删除身份源"}
        </Button>
      </div>
      <div role="status" className="min-h-5 text-sm">
        {pending ? "正在处理…" : error}
      </div>
    </section>
  )
}

function ProviderDialog({
  directory,
  item,
  system,
  base,
  csrf,
  save,
  onClose,
  onComplete,
}: {
  directory: ProviderDirectory
  item?: Provider
  system: boolean
  base: string
  csrf: string
  save: (path: string, init: RequestInit) => Promise<unknown>
  onClose: () => void
  onComplete: () => void
}) {
  const [kind, setKind] = useState<Kind>(
    item?.type ?? (system ? "dingtalk" : "feishu")
  )
  const [usernameSource, setUsernameSource] = useState(
    item?.usernameSource ?? "none"
  )
  const [rejectMissing, setRejectMissing] = useState(
    item?.rejectMissingUsername ?? false
  )
  const [impact, setImpact] = useState<AdministratorImpact>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const availableTypes = system
    ? providerTypes.filter(({ value }) => value === "dingtalk")
    : providerTypes
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    const fields = new FormData(event.currentTarget)
    setPending(true)
    setError("")
    try {
      await save(
        `${base}/providers/${kind}${item ? `/${encodeURIComponent(item.id)}` : ""}`,
        {
          method: item ? "PUT" : "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            ...impactHeader(impact),
          },
          body: JSON.stringify({
            displayName: String(fields.get("displayName")).trim(),
            tenantId: item?.tenantId ?? String(fields.get("tenantId")).trim(),
            clientId: item?.clientId ?? String(fields.get("clientId")).trim(),
            clientSecret: fields.get("clientSecret"),
            enabled: fields.has("enabled"),
            autoCreateMembers: fields.has("autoCreateMembers"),
            usernameSource,
            rejectMissingUsername: usernameSource !== "none" && rejectMissing,
            autoReactivateMembers: fields.has("autoReactivateMembers"),
            expectedRevision: item?.revision ?? 0,
          }),
        }
      )
      onComplete()
    } catch (e) {
      setImpact(e instanceof ImpactRequired ? e.impact : undefined)
      if (e instanceof ImpactRequired && !impact) return
      setError((e as Error).message)
    } finally {
      setPending(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !pending) onClose()
      }}
    >
      <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{item ? "编辑身份源" : "添加身份源"}</DialogTitle>
        </DialogHeader>
        <form
          onSubmit={submit}
          onChange={() => setImpact(undefined)}
          className="flex min-h-0 flex-col"
        >
          <div className="min-h-0 overflow-y-auto px-1 py-1">
            <FieldGroup className="gap-3">
              <Field>
                <FieldLabel htmlFor="provider-type">类型</FieldLabel>
                <Select<Kind>
                  items={availableTypes}
                  value={kind}
                  disabled={pending || !!item || system}
                  onValueChange={(value) => {
                    if (value) setKind(value)
                  }}
                >
                  <SelectTrigger id="provider-type" className="h-9 w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {availableTypes.map(({ value, label }) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field>
                <FieldLabel htmlFor="provider-name">登录页显示名称</FieldLabel>
                <Input
                  id="provider-name"
                  name="displayName"
                  defaultValue={item?.displayName}
                  maxLength={128}
                  required
                  readOnly={pending}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="provider-tenant">
                  {kind === "feishu"
                    ? "飞书租户标识（Tenant Key）"
                    : "钉钉组织标识（Corp ID）"}
                </FieldLabel>
                <Input
                  id="provider-tenant"
                  name="tenantId"
                  defaultValue={item?.tenantId}
                  maxLength={256}
                  required
                  readOnly={pending || !!item}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="provider-app">应用 ID</FieldLabel>
                <Input
                  id="provider-app"
                  name="clientId"
                  defaultValue={item?.clientId}
                  maxLength={256}
                  required
                  readOnly={pending || !!item}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="provider-secret">应用密钥</FieldLabel>
                <Input
                  id="provider-secret"
                  name="clientSecret"
                  type="password"
                  autoComplete="new-password"
                  placeholder={item ? "留空则保留现有密钥" : undefined}
                  maxLength={4096}
                  required={!item}
                  readOnly={pending}
                />
              </Field>
              <ProviderSetup directory={directory} kind={kind} />
              {!system && (
                <>
                  <Field>
                    <FieldLabel htmlFor="provider-username">
                      新成员的登录用户名
                    </FieldLabel>
                    <Select
                      items={usernameSources}
                      value={usernameSource}
                      disabled={pending}
                      onValueChange={(v) => {
                        if (v) setUsernameSource(v)
                      }}
                    >
                      <SelectTrigger
                        id="provider-username"
                        className="h-9 w-full"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {usernameSources.map((s) => (
                            <SelectItem key={s.value} value={s.value}>
                              {s.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                  {usernameSource !== "none" && (
                    <Field orientation="horizontal">
                      <Checkbox
                        id="reject-missing"
                        nativeButton
                        render={<button type="button" />}
                        checked={rejectMissing}
                        disabled={pending}
                        onCheckedChange={setRejectMissing}
                      />
                      <FieldLabel htmlFor="reject-missing">
                        无法分配用户名时拒绝创建成员
                      </FieldLabel>
                    </Field>
                  )}
                </>
              )}
              <Field orientation="horizontal" data-disabled={pending}>
                <Checkbox
                  id="provider-enabled"
                  name="enabled"
                  nativeButton
                  render={<button type="button" />}
                  defaultChecked={item?.enabled ?? true}
                  disabled={pending}
                />
                <FieldLabel htmlFor="provider-enabled">
                  允许使用此应用登录
                </FieldLabel>
              </Field>
              {!system && (
                <Field orientation="horizontal" data-disabled={pending}>
                  <Checkbox
                    id="provider-create-members"
                    name="autoCreateMembers"
                    nativeButton
                    render={<button type="button" />}
                    defaultChecked={item?.autoCreateMembers ?? false}
                    disabled={pending}
                  />
                  <FieldLabel htmlFor="provider-create-members">
                    首次登录时自动创建成员
                  </FieldLabel>
                </Field>
              )}
              <Field orientation="horizontal" data-disabled={pending}>
                <Checkbox
                  id="provider-reactivate-members"
                  name="autoReactivateMembers"
                  nativeButton
                  render={<button type="button" />}
                  defaultChecked={item?.autoReactivateMembers ?? false}
                  disabled={pending}
                />
                <FieldLabel htmlFor="provider-reactivate-members">
                  复职核实后自动解除离职限制
                </FieldLabel>
              </Field>
            </FieldGroup>
            <div className="form-feedback" role="status" aria-live="polite">
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
            </div>
          </div>
          {impact && (
            <p role="alert" className="text-sm text-destructive">
              {describeImpact(impact)}
              {!!impact.managedMembers && (
                <>
                  由该身份源管理的 {impact.managedMembers}{" "}
                  名成员将暂停所有登录方式，重新启用后需再次核实在职状态。
                </>
              )}
            </p>
          )}
          <DialogFooter className="shrink-0">
            <Button
              variant="outline"
              type="button"
              disabled={pending}
              onClick={onClose}
            >
              取消
            </Button>
            <Button type="submit" disabled={pending}>
              {pending ? "正在保存…" : impact ? "确认并停用" : "保存"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ProviderSetup({
  directory,
  kind,
}: {
  directory: ProviderDirectory
  kind: Kind
}) {
  return (
    <dl className="grid-cols-1 gap-2 [&>dd]:mb-2">
      <dt>登录回调地址</dt>
      <dd>
        <RecordIdentifier
          value={
            kind === "feishu"
              ? directory.feishuCallback
              : directory.dingTalkCallback
          }
          label="登录回调地址"
          multiline
        />
      </dd>
      <dt>账号绑定回调地址</dt>
      <dd>
        <RecordIdentifier
          value={
            kind === "feishu"
              ? directory.feishuLinkCallback
              : directory.dingTalkLinkCallback
          }
          label="账号绑定回调地址"
          multiline
        />
      </dd>
      <dt>所需上游权限</dt>
      <dd>
        {kind === "feishu"
          ? "用户身份、通讯录基本信息、用户受雇信息；可见范围包含预期成员"
          : "openid corpid、用户资料和员工通讯录；可见范围包含预期成员"}
      </dd>
    </dl>
  )
}

type CredentialCheck = {
  status: "accepted" | "denied" | "unavailable"
  revision: number
  checkedAt: string
}
const checkMessages = {
  accepted: "应用凭据检查通过",
  denied: "上游拒绝应用授权",
  unavailable: "检查未完成，请检查应用凭据或稍后重试",
}

function ProviderCheck({
  item,
  base,
  csrf,
  save,
}: {
  item: Provider
  base: string
  csrf: string
  save: (path: string, init: RequestInit) => Promise<unknown>
}) {
  const [pending, setPending] = useState(false)
  const [result, setResult] = useState<CredentialCheck>()
  const [error, setError] = useState("")
  async function check() {
    if (pending) return
    setPending(true)
    setResult(undefined)
    setError("")
    try {
      setResult(
        (await save(
          `${base}/providers/${item.type}/${encodeURIComponent(item.id)}/check`,
          { method: "POST", headers: { "X-CSRF-Token": csrf } }
        )) as CredentialCheck
      )
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setPending(false)
    }
  }
  return (
    <div>
      <Button variant="outline" onClick={() => void check()} disabled={pending}>
        {pending ? "正在检查…" : "检查已保存凭据"}
      </Button>
      <div className="form-feedback" role="status" aria-live="polite">
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {result && (
          <Alert>
            <AlertDescription>
              <span>
                {checkMessages[result.status]}（配置版本 {result.revision}）
              </span>
              <RecordTime value={result.checkedAt} />
              <span>此项仅检查应用凭据。</span>
            </AlertDescription>
          </Alert>
        )}
      </div>
    </div>
  )
}

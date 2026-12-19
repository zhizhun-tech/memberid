import { useRef, useState, type FormEvent } from "react"
import { Plus, Trash2 } from "lucide-react"
import {
  DirectoryResults,
  DirectoryState,
  RecordIdentifier,
} from "@/components/directory"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { RequestError } from "@/request-error"
import { saveResourceEdit } from "./api-resource-save"
import { APIAccess } from "@/APIAccess"
import { APIVerifiers } from "@/APIVerifiers"
import { APIDelegations } from "@/APIDelegations"

type Scope = { name: string; description: string }
export type APIResource = {
  id: string
  ownerOrganizationId: string
  resourceUri: string
  displayName: string
  scopes: Scope[]
  enabled: boolean
  revision: number
}

type Panel =
  | { kind: "create"; resource?: undefined }
  | { kind: "edit" | "detail" | "status" | "verifiers"; resource: APIResource }

export function APIResources({
  items,
  owner,
  request,
  csrf,
}: {
  items: APIResource[]
  owner: { id: string; displayName: string }
  request: <T>(path: string, init?: RequestInit) => Promise<T>
  csrf: string
}) {
  const [resources, setResources] = useState(items)
  const [panel, setPanel] = useState<Panel>()
  const [error, setError] = useState("")
  const [pending, setPending] = useState(false)
  const resource = panel?.resource
  const toggle = resource?.enabled ? "停用" : "启用"
  function open(next?: Panel) {
    setError("")
    setPanel(next)
  }
  async function save(change: object) {
    const base = `/api/organizations/${encodeURIComponent(owner.id)}/api-resources`
    setPending(true)
    setError("")
    try {
      const updated = await request<APIResource>(
        resource ? `${base}/${resource.id}` : base,
        {
          method: resource ? "PATCH" : "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(
            resource
              ? { expectedRevision: resource.revision, ...change }
              : change
          ),
        }
      )
      setResources((current) =>
        resource
          ? current.map((item) => (item.id === updated.id ? updated : item))
          : [...current, updated]
      )
      open({ kind: "detail", resource: updated })
    } catch (e) {
      if (e instanceof RequestError && e.status === 409)
        setError(
          resource
            ? "资源已更新，请刷新后重试。"
            : "该资源 URI 已被占用，请更换。"
        )
      else if (e instanceof RequestError && e.status === 400)
        setError("请检查资源 URI 和权限名称。名称不得重复或使用保留名称。")
      else setError(e instanceof Error ? e.message : "操作失败，请重试。")
    } finally {
      setPending(false)
    }
  }
  return (
    <section aria-label="API 资源列表">
      <div className="flex flex-wrap justify-end gap-2 pb-4">
        <APIDelegations owner={owner} request={request} csrf={csrf} />
        <APIAccess key={owner.id} owner={owner} request={request} csrf={csrf} />
        <Button onClick={() => open({ kind: "create" })}>
          <Plus data-icon="inline-start" />
          登记 API 资源
        </Button>
      </div>
      <div className="overflow-hidden rounded-md border">
        <DirectoryResults
          count={resources.length}
          empty={<DirectoryState kind="empty" title="尚未登记 API 资源" />}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>资源名称</TableHead>
                <TableHead>资源 URI</TableHead>
                <TableHead>权限数</TableHead>
                <TableHead>状态</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {resources.map((item) => (
                <TableRow key={item.id}>
                  <TableCell>
                    <Button
                      variant="link"
                      onClick={() => open({ kind: "detail", resource: item })}
                    >
                      {item.displayName}
                    </Button>
                  </TableCell>
                  <TableCell>
                    <span
                      className="block max-w-96 truncate"
                      title={item.resourceUri}
                    >
                      {item.resourceUri}
                    </span>
                  </TableCell>
                  <TableCell>{item.scopes.length}</TableCell>
                  <TableCell>
                    <Badge variant={item.enabled ? "secondary" : "outline"}>
                      {item.enabled ? "已启用" : "已停用"}
                    </Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DirectoryResults>
      </div>
      <Dialog
        open={!!panel}
        onOpenChange={(show) => {
          if (!show && !pending) open()
        }}
      >
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {panel?.kind === "create"
                ? "登记 API 资源"
                : panel?.kind === "edit"
                  ? "编辑 API 资源"
                  : panel?.kind === "status"
                    ? `${toggle} API 资源`
                    : resource?.displayName}
            </DialogTitle>
          </DialogHeader>
          {panel?.kind === "verifiers" && (
            <APIVerifiers
              resource={panel.resource}
              request={request}
              csrf={csrf}
              pending={pending}
              setPending={setPending}
              back={() => open({ ...panel, kind: "detail" })}
            />
          )}
          {panel?.kind === "detail" && (
            <>
              <FieldGroup>
                <Field>
                  <FieldLabel>所属组织</FieldLabel>
                  {owner.displayName}
                </Field>
                <Field>
                  <FieldLabel>资源 ID</FieldLabel>
                  <RecordIdentifier value={panel.resource.id} label="资源 ID" />
                </Field>
                <Field>
                  <FieldLabel>资源 URI</FieldLabel>
                  <RecordIdentifier
                    value={panel.resource.resourceUri}
                    label="资源 URI"
                  />
                </Field>
                {panel.resource.scopes.map((scope) => (
                  <Field key={scope.name}>
                    <FieldLabel className="break-all">
                      {scope.description}
                    </FieldLabel>
                    <RecordIdentifier
                      value={`${panel.resource.id}/${scope.name}`}
                      label={`${scope.name} 完整权限名称`}
                    />
                  </Field>
                ))}
              </FieldGroup>
              <DialogFooter>
                <Button
                  variant="outline"
                  onClick={() => open({ ...panel, kind: "verifiers" })}
                >
                  令牌查询凭据
                </Button>
                <Button
                  variant="outline"
                  onClick={() => open({ ...panel, kind: "status" })}
                >
                  {toggle}
                </Button>
                <Button onClick={() => open({ ...panel, kind: "edit" })}>
                  编辑
                </Button>
              </DialogFooter>
            </>
          )}
          {panel?.kind === "status" && (
            <>
              <p className="break-all">
                确认{toggle}“{panel.resource.displayName}”？
                {panel.resource.enabled &&
                  "停用后，批准、委托、查询凭据、待处理登录和相关授权将失效，重新启用也无法恢复。离线验证的令牌可能继续有效至到期。"}
              </p>
              <p role="alert" className="min-h-6 text-destructive">
                {error}
              </p>
              <DialogFooter>
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => open({ ...panel, kind: "detail" })}
                >
                  取消
                </Button>
                <Button
                  variant={panel.resource.enabled ? "destructive" : "default"}
                  disabled={pending}
                  onClick={() => save({ enabled: !panel.resource.enabled })}
                >
                  确认{toggle}
                </Button>
              </DialogFooter>
            </>
          )}
          {(panel?.kind === "create" || panel?.kind === "edit") && (
            <ResourceEditor
              resource={resource}
              pending={pending}
              error={error}
              save={save}
              cancel={() =>
                open(resource ? { kind: "detail", resource } : undefined)
              }
            />
          )}
        </DialogContent>
      </Dialog>
    </section>
  )
}

function ResourceEditor({
  resource,
  save,
  cancel,
  pending,
  error,
}: {
  resource?: APIResource
  save: (change: object) => void
  cancel: () => void
  pending: boolean
  error: string
}) {
  const [rows, setRows] = useState(() =>
    (resource?.scopes ?? [{ name: "", description: "" }]).map((scope, key) => ({
      ...scope,
      key,
    }))
  )
  const next = useRef(rows.length)
  const [validation, setValidation] = useState("")
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const scopes = rows.map(({ key }) => ({
      name: String(form.get(`name-${key}`)),
      description: String(form.get(`description-${key}`)).trim(),
    }))
    if (new Set(scopes.map((s) => s.name)).size !== scopes.length) {
      setValidation("权限名称不能重复。")
      return
    }
    setValidation("")
    const change = {
      displayName: String(form.get("displayName")).trim(),
      ...(!resource && { resourceUri: form.get("resourceUri") }),
      scopes,
    }
    saveResourceEdit(
      resource?.enabled ? resource.scopes : [],
      scopes,
      (message) => window.confirm(message),
      () => save(change)
    )
  }
  return (
    <form onSubmit={submit}>
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor="resource-name">资源名称</FieldLabel>
          <Input
            required
            id="resource-name"
            name="displayName"
            defaultValue={resource?.displayName}
            maxLength={128}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="resource-uri">资源 URI</FieldLabel>
          <Input
            id="resource-uri"
            name="resourceUri"
            required
            type="url"
            pattern="https://[^?#]+"
            readOnly={!!resource}
            defaultValue={resource?.resourceUri}
            placeholder="https://api.example.test/v1"
            maxLength={2048}
          />
          {!resource && (
            <p className="text-sm text-muted-foreground">
              登记后无法更改 URI，停用也不会释放。
            </p>
          )}
        </Field>
        {rows.map(({ key, name, description }, i) => (
          <div className="flex items-end gap-2" key={key}>
            <Field className="w-2/5">
              <FieldLabel htmlFor={`name-${key}`}>权限名称</FieldLabel>
              <Input
                required
                id={`name-${key}`}
                name={`name-${key}`}
                defaultValue={name}
                pattern="[a-z][a-z0-9._\-]{0,63}"
                title="小写字母开头，可含小写字母、数字、点、下划线和连字符"
                placeholder="read"
                maxLength={64}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`description-${key}`}>权限说明</FieldLabel>
              <Input
                required
                id={`description-${key}`}
                name={`description-${key}`}
                defaultValue={description}
                maxLength={256}
              />
            </Field>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label={`移除第 ${i + 1} 项权限`}
              disabled={pending || rows.length === 1}
              onClick={() => setRows(rows.filter((r) => r.key !== key))}
            >
              <Trash2 />
            </Button>
          </div>
        ))}
        <Button
          className="self-start"
          type="button"
          variant="outline"
          disabled={pending || rows.length >= 64}
          onClick={() =>
            setRows([
              ...rows,
              { key: next.current++, name: "", description: "" },
            ])
          }
        >
          <Plus data-icon="inline-start" />
          添加权限
        </Button>
      </FieldGroup>
      <p className="min-h-8 py-1 text-sm text-destructive" role="alert">
        {validation || error}
      </p>
      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          disabled={pending}
          onClick={cancel}
        >
          取消
        </Button>
        <Button type="submit" disabled={pending}>
          {resource ? "保存" : "登记"}
        </Button>
      </DialogFooter>
    </form>
  )
}

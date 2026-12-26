import { Alert, Button, Checkbox, Input, Modal, Select, Table, Tabs, Tag, Typography } from "antd"
import { useState } from "react"
import { integrationInfo } from "./integration.ts"
import { linkTo } from "../navigation.ts"
import {
  type Scope,
  Identifier,
  lines,
  OneTimeSecret,
  useQuery,
  useReview,
  uuid,
} from "./tasks.tsx"
import type { Models } from "./transport.ts"
import { consentLabels } from "./decisions.ts"
import * as api from "./api.ts"

type Resource = Models["APIResource"]
type Verifier = Models["APIVerifier"]
type Op = Models["APIVerifierCommand"]["operation"]
type Credentials = { id: string; secret: string }

export function Resources(props: Scope) {
  const { organizationId: org, workspace } = props
  const [target, select] = useState<string>()
  const [recycle, setRecycle] = useState(false)
  const load = api.listAPIResources(org)
  const { data, status, reload } = useQuery(workspace, org, load)
  const { review, feedback } = useReview(workspace)
  function done() {
    select(undefined)
    reload()
  }
  return (
    <>
      <div className="app-toolbar">
        <h2>API 资源</h2>
        <div className="app-actions">
          <Button onClick={reload}>刷新</Button>
          <Button type="primary" onClick={() => select("add")}>
            注册 API
          </Button>
        </div>
      </div>
      {status}
      {feedback}
      <Tabs
        activeKey={recycle ? "recycle" : "registered"}
        onChange={(key) => setRecycle(key === "recycle")}
        items={[
          { key: "registered", label: "已注册" },
          { key: "recycle", label: "回收站" },
        ]}
      />
      {data && (
        <Table<Resource>
          size="middle"
          pagination={{ hideOnSinglePage: true }}
          scroll={{ x: 630 }}
          rowKey="id"
          dataSource={data.items.filter((r) => Boolean(r.recoverUntil) === recycle)}
          locale={{ emptyText: recycle ? "回收站为空" : "尚未注册 API" }}
          columns={[
            {
              key: "name",
              title: "资源名称",
              render: (_, r) => <Identifier name={r.displayName} id={r.id} />,
            },
            {
              key: "uri",
              title: "默认 URI",
              render: (_, r) => <Typography.Text copyable>{r.defaultUri}</Typography.Text>,
            },
            {
              key: "status",
              title: recycle ? "恢复截止时间" : "状态",
              render: (_, r) => r.recoverUntil ? new Date(r.recoverUntil).toLocaleString() : (
                <Tag color={r.enabled ? "success" : undefined}>
                  {r.enabled ? "已启用" : "已停用"}
                </Tag>
              ),
            },
            {
              key: "action",
              title: "操作",
              render: (_, r) => (
                <Button
                  type="link"
                  size="small"
                  aria-label={"管理 " + r.displayName}
                  onClick={() => select(r.id)}
                >
                  管理
                </Button>
              ),
            },
          ]}
        />
      )}
      {target && (
        <Modal
          open
          footer={null}
          width={760}
          title={target === "add" ? "注册 API" : "管理 API"}
          onCancel={() => select(undefined)}
        >
          {target === "add" ? (
            <ResourceForm
              organizationId={org}
              save={(body) =>
                review(
                  "注册 API",
                  <Summary resource={body} />,
                  api.createAPIResource(org, body),
                  load,
                  () => true,
                  done
                )
              }
            />
          ) : (
            data && <ResourceDetails {...props} id={target} done={done} metadata={data} />
          )}
        </Modal>
      )}
    </>
  )
}
type Registration = Models["APIResourceRegistration"]
type Permission = Registration["scopes"][number]
type Mode = NonNullable<Permission["mode"]>
const modes: Record<Mode, string> = {
  delegated: "仅成员委托",
  application: "仅应用自主访问",
  both: "成员委托和应用自主访问",
}
const modeOptions = Object.entries(modes).map(([value, label]) => ({ value, label }))
const consentOptions = Object.entries(consentLabels).map(([value, label]) => ({ value, label }))
const policyLabels = { open: "默认允许申请", restricted: "仅指定应用可申请" }
const policyOptions = Object.entries(policyLabels).map(([value, label]) => ({ value, label }))

function scopeLabel(s: Permission) {
  const mode = modes[s.mode ?? "delegated"]
  return s.mode === "application" ? mode :
    [mode, consentLabels[s.consentBy ?? "member"], policyLabels[s.clientPolicy ?? "restricted"]].join(" · ")
}

function Summary({ resource: r }: { resource: Registration }) {
  return (
    <div className="app-preview">
      <Identifier name={r.displayName} id={r.resourceUri ?? "自动生成默认 URI"} />
      {r.scopes.map((scope) => (
        <span key={scope.name}>
          {scope.name} · {scope.description} · {scopeLabel(scope)}
        </span>
      ))}
    </div>
  )
}

function ResourceForm({
  item,
  organizationId,
  save,
}: {
  item?: Resource
  organizationId?: string
  save: (value: Registration) => void
}) {
  const [rows, set] = useState<(Permission & { key: string })[]>(() =>
    (item?.scopes ?? [{ name: "", description: "" }]).map((s: Permission) => ({
      ...s,
      clientPolicy: s.clientPolicy ?? (s.id && s.mode !== "application" ? "restricted" : "open"),
      key: crypto.randomUUID(),
    }))
  )
  const [error, fail] = useState("")
  return (
    <form
      className="app-fields"
      onSubmit={(e) => {
        e.preventDefault()
        const form = new FormData(e.currentTarget)
        const scopes = rows.map(({ key, mode, consentBy, clientPolicy }) => {
          const name = String(form.get("scope-" + key)).trim()
          return {
            id: item?.scopes.find((scope) => scope.name === name)?.id,
            name,
            description: String(form.get("description-" + key)).trim(),
            mode: mode ?? "delegated",
            consentBy: mode === "application" ? undefined : consentBy ?? "member",
            clientPolicy: mode === "application" ? undefined : clientPolicy ?? "open",
          }
        })
        if (
          new Set(scopes.map((s) => s.name)).size !== scopes.length ||
          scopes.some((s) => !s.description)
        )
          return fail("请检查重复的权限名或空白的权限说明")
        fail("")
        save({
          displayName: String(form.get("displayName")).trim(),
          resourceUri: item?.defaultUri ?? (String(form.get("resourceUri")).trim() || undefined),
          scopes,
        })
      }}
    >
      <label>
        API 名称
        <Input name="displayName" maxLength={128} required defaultValue={item?.displayName} />
      </label>
      {!item && (
        <div>
          <label>
            自定义 HTTPS URI（可选）
            <Input type="url" name="resourceUri" maxLength={2048} allowClear placeholder="留空使用默认 URI" />
          </label>
          <Typography.Link href={linkTo("domains", organizationId)} target="_blank" rel="noopener">
            验证组织域名
          </Typography.Link>
        </div>
      )}
      <fieldset>
        <legend>权限</legend>
        <Alert
          type="info"
          title="选择每项权限可用于哪些访问方式。成员委托和应用自主访问需要分别授权。"
        />
        {rows.map((r, i) => (
          <div className="app-grid" key={r.key}>
            <label>
              权限名
              <Input
                aria-label={"权限名 " + (i + 1)}
                pattern="[a-z][a-z0-9._\-]{0,63}"
                required
                name={"scope-" + r.key}
                defaultValue={r.name}
              />
            </label>
            <label>
              权限说明
              <Input
                aria-label={"权限说明 " + (i + 1)}
                required
                maxLength={256}
                name={"description-" + r.key}
                defaultValue={r.description}
              />
            </label>
            <label>
              访问方式
              <Select<Mode>
                aria-label={"访问方式 " + (i + 1)}
                options={modeOptions}
                value={r.mode ?? "delegated"}
                onChange={(mode) =>
                  set(rows.map((row) => (row.key === r.key ? { ...row, mode } : row)))
                }
              />
            </label>
            {r.mode !== "application" && (
              <label>
                委托权限申请
                <Select<NonNullable<Permission["clientPolicy"]>>
                  aria-label={"委托权限申请 " + (i + 1)}
                  options={policyOptions}
                  value={r.clientPolicy ?? "open"}
                  onChange={(clientPolicy) =>
                    set(rows.map((row) => (row.key === r.key ? { ...row, clientPolicy } : row)))
                  }
                />
              </label>
            )}
            {r.mode !== "application" && (
              <label>
                委托权限同意人
                <Select<NonNullable<Permission["consentBy"]>>
                  aria-label={"委托权限同意人 " + (i + 1)}
                  options={consentOptions}
                  value={r.consentBy ?? "member"}
                  onChange={(consentBy) =>
                    set(rows.map((row) => (row.key === r.key ? { ...row, consentBy } : row)))
                  }
                />
              </label>
            )}
            <div>
              <Button
                disabled={rows.length === 1}
                onClick={() => set(rows.filter((row) => row.key !== r.key))}
              >
                移除权限
              </Button>
            </div>
          </div>
        ))}
        <div>
          <Button
            disabled={rows.length >= 64}
            onClick={() => set([...rows, { key: crypto.randomUUID(), name: "", description: "" }])}
          >
            添加权限
          </Button>
        </div>
      </fieldset>
      <div>
        <Button htmlType="submit" type="primary">
          核对设置
        </Button>
      </div>
      <div role="alert" className="app-danger">
        {error}
      </div>
    </form>
  )
}

function Integration({ metadata, item }: { metadata: Models["APIResourceList"]; item: Resource }) {
  const [result, setResult] = useState<"copied" | "failed">()
  const text = integrationInfo(metadata, item)
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setResult("copied")
    } catch {
      setResult("failed")
    }
  }
  return (
    <>
      <div className="app-actions">
        <Button onClick={copy}>复制接入信息</Button>
        {metadata.serviceDocumentation && (
          <Typography.Link href={metadata.serviceDocumentation} target="_blank" rel="noreferrer">
            API 接入指南
          </Typography.Link>
        )}
        <span role="status">{result === "copied" ? "已复制" : result === "failed" ? "复制失败，请手动复制下方内容" : ""}</span>
      </div>
      {result === "failed" && <Input.TextArea aria-label="API 接入信息" readOnly rows={6} value={text} onFocus={(e) => e.target.select()} />}
    </>
  )
}

function ResourceDetails(props: Scope & { id: string; done: () => void; metadata: Models["APIResourceList"] }) {
  const { organizationId: org, workspace, id, done } = props
  const load = api.getAPIResource(org, id)
  const { data: item, status, reload } = useQuery(workspace, id, load)
  const { review, feedback } = useReview(workspace)
  const [panel, set] = useState<"info" | "edit" | "credentials" | "uri">("info")
  const [original, replace] = useState("")
  const [draft, change] = useState("")
  if (!item) return status
  const same = (fresh: Resource) => fresh.revision === item.revision
  const expectedRevision = item.revision
  const lifecycle = (operation: Models["APIResourceOperation"]["operation"]) => {
    const action = {
      delete: "移入回收站",
      restore: "恢复 API",
      purge: "永久删除 API",
    }[operation]
    const impact = {
      delete: "立即停止签发和在线验证，保留授权和 URI 30 天。到期后永久删除。离线验证的令牌仍可能有效至过期。",
      restore: item.restoreEnabled
        ? "恢复为已启用。仍有效的授权可以继续使用。"
        : "恢复后保持停用。",
      purge: "此操作无法撤销。永久撤销关联授权、委托和查询凭据，释放自定义 URI。已签发的 JWT 在过期前仍可能通过离线验证。",
    }[operation]
    review(
      action,
      <>
        <Identifier name={item.displayName} id={item.id} />
        <Alert type={operation === "purge" ? "error" : "warning"} title={impact} />
        {item.customUris.map((uri) => <div key={uri}>{uri}</div>)}
      </>,
      api.changeAPIResourceLifecycle(org, id, { operation, expectedRevision }),
      load,
      same,
      done
    )
  }
  if (item.recoverUntil) {
    return (
      <>
        <div className="app-fields">
          <Identifier name={item.displayName} id={id} />
          <div>恢复截止时间 · {new Date(item.recoverUntil).toLocaleString()}</div>
          <div>删除前状态 · {item.restoreEnabled ? "已启用" : "已停用"}</div>
          {[item.defaultUri, ...item.customUris].map((uri) => <div key={uri}>{uri}</div>)}
          <div className="app-actions">
            <Button type="primary" onClick={() => lifecycle("restore")}>恢复 API</Button>
            <Button danger onClick={() => lifecycle("purge")}>永久删除</Button>
            <Button onClick={reload}>刷新</Button>
          </div>
        </div>
        {feedback}
        <Verifiers {...props} resource={item} />
      </>
    )
  }
  function editURI(uri: string) {
    replace(uri)
    change(uri)
    set("uri")
  }
  const saveURI = (oldURI: string, newURI: string) => {
    const customUris = item.customUris.filter((uri) => uri !== oldURI)
    if (newURI) customUris.push(newURI)
    review(
      !oldURI ? "添加自定义 URI" : newURI ? "替换自定义 URI" : "移除自定义 URI",
      <>
        <Identifier name={item.displayName} id={id} />
        {oldURI && (
          <Alert type="warning" title="以下权限名称将停止接受新请求"
            description={item.scopes.map((s) => <div key={s.id}>{oldURI}/{s.name}</div>)} />
        )}
        {newURI && (
          <>
            <strong>新增权限名称</strong>
            {item.scopes.map((s) => <div key={s.id}>{newURI}/{s.name}</div>)}
          </>
        )}
        <strong>保存后注册的 URI</strong>
        {[item.defaultUri, ...customUris].map((uri) => <div key={uri}>{uri}</div>)}
      </>,
      api.updateAPIResource(org, id, { expectedRevision, customUris }),
      load,
      same,
      done
    )
  }
  return (
    <>
      <div className="app-fields">
        <Identifier name={item.displayName} id={id} />
        {props.metadata.issuer && <Integration key={expectedRevision} item={item} metadata={props.metadata} />}
        <div>默认 URI <Typography.Text copyable code>{item.defaultUri}</Typography.Text></div>
        {item.customUris.map((uri) => (
          <div key={uri} className="app-actions">
            自定义 URI <Typography.Text copyable code>{uri}</Typography.Text>
            <Button onClick={() => editURI(uri)}>替换</Button>
            <Button danger onClick={() => saveURI(uri, "")}>移除</Button>
          </div>
        ))}
        <div className="app-actions">
          <Tag>修订 {expectedRevision}</Tag>
          <Button
            onClick={() => {
              set("info")
              reload()
            }}
          >
            重新查询
          </Button>
          <Button onClick={() => set("edit")}>编辑</Button>
          <Button onClick={() => editURI("")}>添加自定义 URI</Button>
          <Button onClick={() => set("credentials")}>令牌查询凭据</Button>
          <Button
            danger={item.enabled}
            onClick={() =>
              review(
                item.enabled ? "停用 API" : "启用 API",
                <>
                  <Identifier name={item.displayName} id={id} />
                  <p className="app-danger">
                    {item.enabled
                      ? "暂停签发令牌和在线验证，保留授权、委托和查询凭据。已签发的 JWT 在过期前仍可能通过离线验证。"
                      : "仍有效的授权和凭据可继续使用。已撤销或过期的权限和凭据不会恢复。"}
                  </p>
                </>,
                api.updateAPIResource(org, id, { expectedRevision, enabled: !item.enabled }),
                load,
                same,
                done
              )
            }
          >
            {item.enabled ? "停用" : "启用"}
          </Button>
          <Button danger onClick={() => lifecycle("delete")}>移入回收站</Button>
        </div>
      </div>
      {feedback}
      {panel === "uri" && (
        <form className="app-fields" onSubmit={(event) => {
          event.preventDefault()
          saveURI(original, draft)
        }}>
          {original && <div>替换 <Typography.Text code>{original}</Typography.Text></div>}
          <label>
            {original ? "新的 HTTPS URI" : "添加自定义 HTTPS URI"}
            <Input required type="url" maxLength={2048} value={draft} onChange={(e) => change(e.target.value)} />
          </label>
          <div className="app-actions">
            <Button type="primary" htmlType="submit"
              disabled={!draft.startsWith("https://") || item.customUris.includes(draft)}>
              {original ? "替换 URI" : "添加 URI"}
            </Button>
            <Button onClick={() => set("info")}>取消</Button>
            <Typography.Link href={linkTo("domains", org)} target="_blank" rel="noopener">
              验证组织域名
            </Typography.Link>
          </div>
        </form>
      )}
      {panel === "info" &&
        item.scopes.map((s) => (
          <div key={s.id}>
            <strong>{s.description} · {scopeLabel(s)}</strong>
            {[item.defaultUri, ...item.customUris].map((uri) => (
              <div key={uri}><Typography.Text copyable code>{uri + "/" + s.name}</Typography.Text></div>
            ))}
            <Typography.Text type="secondary">权限 ID </Typography.Text>
            <Typography.Text copyable code>{s.id}</Typography.Text>
          </div>
        ))}
      {panel === "edit" && (
        <ResourceForm
          item={item}
          save={(body) => {
            const removed = item.scopes.filter((s) => {
              const next = body.scopes.find((n) => n.name === s.name)
              return !next || (next.mode !== "both" && next.mode !== (s.mode ?? "delegated"))
            })
            const tightened = body.scopes.filter((s) =>
              s.consentBy === "administrator" && item.scopes.some((old) =>
                old.id === s.id && old.mode !== "application" && old.consentBy !== "administrator"))
            const restricted = body.scopes.filter((s) =>
              s.clientPolicy === "restricted" && item.scopes.some((old) =>
                old.id === s.id && old.clientPolicy === "open"))
            review(
              "更新 API",
              <>
                <Summary resource={body} />
                {restricted.length > 0 && (
                  <Alert type="warning" title={"使用默认规则的应用将失去以下权限的申请资格和已有授权 · " +
                    restricted.map((s) => s.name).join("、")} />
                )}
                {tightened.length > 0 && (
                  <Alert type="warning" title={"以下权限的个人同意将失效，已有组织同意保留 · " +
                    tightened.map((s) => s.name).join("、")} />
                )}
                {removed.length > 0 && (
                  <Alert
                    type="warning"
                    title={
                      "移除权限或访问方式将中止依赖它们的授权和委托 · " +
                      removed.map((s) => s.name).join("、")
                    }
                  />
                )}
              </>,
              api.updateAPIResource(org, id, {
                expectedRevision,
                displayName: body.displayName,
                scopes: body.scopes,
              }),
              load,
              same,
              done
            )
          }}
        />
      )}
      {panel === "credentials" && <Verifiers {...props} resource={item} />}
    </>
  )
}

function Verifiers(props: Scope & { resource: Resource }) {
  const { organizationId: org, workspace, resource } = props
  const { data, status, reload } = useQuery(
    workspace,
    resource.id,
    api.listAPIVerifiers(org, resource.id)
  )
  const [selected, select] = useState<string>()
  const [credential, show] = useState<Credentials>()
  const existing = data?.items.find((v) => v.id === selected)
  return (
    <>
      <div className="app-toolbar">
        <Button
          onClick={() => {
            select(undefined)
            reload()
          }}
        >
          刷新使用情况
        </Button>
        <Button disabled={!resource.enabled} onClick={() => select("add")}>
          创建验证器
        </Button>
      </div>
      {status}
      {data && !selected && (
        <ul className="app-list">
          {data.items.map((v) => (
            <li key={v.id}>
              <Identifier name={v.displayName} id={v.id} />
              <Tag>
                {v.revoked
                  ? "已撤销"
                  : !resource.enabled
                    ? "API 已停用"
                    : !v.current
                      ? "配置失效"
                      : v.overlapping
                        ? v.credentialId
                          ? "轮换中"
                          : "仅旧凭据"
                        : v.credentialId
                          ? "有效"
                          : "未签发"}
              </Tag>
              <Button aria-label={"查看 " + v.displayName} onClick={() => select(v.id)}>
                查看
              </Button>
            </li>
          ))}
        </ul>
      )}
      {selected && data && (
        <>
          <Button onClick={() => select(undefined)}>返回验证器列表</Button>
          {(existing || selected === "add") && (
            <VerifierForm
              key={selected}
              {...props}
              item={existing}
              done={(result) => {
                if (result.secret && result.credentialId)
                  show({ secret: result.secret, id: result.credentialId })
                select(undefined)
                reload()
              }}
            />
          )}
        </>
      )}
      {credential && (
        <OneTimeSecret label="验证凭据 ID" {...credential} close={() => show(undefined)} />
      )}
    </>
  )
}
function VerifierForm({
  workspace,
  organizationId: org,
  resource,
  item,
  done,
}: Scope & {
  resource: Resource
  item?: Verifier
  done: (v: Models["APIVerifierResult"]) => void
}) {
  const { review, feedback } = useReview(workspace)
  const [name, rename] = useState(item?.displayName ?? "")
  const [all, broad] = useState(item?.allOrganizations ?? false)
  const [list, set] = useState(item?.organizationIds?.join("\n") ?? "")
  const [minutes, change] = useState("60")
  const ids = all ? [] : lines(list)
  const valid =
    name.trim() &&
    (all ||
      (ids.length > 0 && ids.every((id) => uuid.test(id)) && ids.length === new Set(ids).size))
  const dirty =
    !!item &&
    (item.displayName !== name.trim() ||
      item.allOrganizations !== all ||
      (!all && (item.organizationIds ?? []).join() !== ids.join()))
  const titles = {
    issue: item?.credentialId ? "立即轮换" : "签发凭据",
    update: "保存验证器",
    stage: "分阶段轮换",
    finish: "提前结束轮换",
    cancel: "取消轮换",
    revoke: "撤销验证器",
    revokeCredential: "撤销凭据",
  }
  const messages = {
    issue: item?.credentialId ? "旧凭据将立即失效。" : "新凭据只显示一次。",
    update: "名称和范围立即生效。",
    stage: "旧凭据将在 " + minutes + " 分钟后失效。",
    finish: "旧凭据将立即失效。",
    cancel: "新凭据将被撤销，原凭据继续有效。",
    revoke: "此验证器的全部凭据将立即失效。",
    revokeCredential: "立即撤销此凭据，其他凭据的有效期保持不变。",
  }
  function command(operation: Op, credentialId?: string) {
    const configure = operation === "update" || !item
    const body: Models["APIVerifierCommand"] = {
      operation,
      id: item?.id,
      expectedResourceRevision: resource.revision,
      expectedRevision: item?.revision,
      credentialId,
      overlapMinutes: operation === "stage" ? Number(minutes) : undefined,
      ...(configure
        ? { displayName: name.trim(), allOrganizations: all, organizationIds: ids }
        : {}),
    }
    review(
      titles[operation],
      <div className="app-preview">
        <Identifier name={resource.displayName} id={resource.id} />
        <Identifier name={configure ? name : item!.displayName} id={item?.id ?? "新验证器"} />
        {configure &&
          (all ? (
            <strong>覆盖当前和未来所有已授权组织</strong>
          ) : (
            ids.map((id) => <code key={id}>{id}</code>)
          ))}
        {credentialId && <code>{credentialId}</code>}
        <strong className="app-danger">{messages[operation]}</strong>
      </div>,
      api.createAPIVerifier(org, resource.id, body),
      api.listAPIVerifiers(org, resource.id),
      (fresh) => !item || fresh.items.some((v) => v.id === item.id && v.revision === item.revision),
      done
    )
  }
  const editable = !item || item.current
  return (
    <div className="app-fields">
      {item && <Identifier name={"验证器 · 修订 " + item.revision} id={item.id} />}
      <label>
        部署名称
        <Input
          value={name}
          name="verifierName"
          maxLength={128}
          disabled={!editable}
          onChange={(e) => rename(e.target.value)}
        />
      </label>
      <Checkbox checked={all} disabled={!editable} onChange={(e) => broad(e.target.checked)}>
        所有当前及未来授权的组织
      </Checkbox>
      {!all && (
        <label>
          组织 ID（每行一个）
          <Input.TextArea value={list} disabled={!editable} onChange={(e) => set(e.target.value)} />
        </label>
      )}
      {!!item?.invalidOrganizationIds?.length && (
        <Alert
          type="warning"
          title={"移除失效的组织 · " + item.invalidOrganizationIds.join("、")}
        />
      )}
      {editable && (
        <div>
          <Button
            type="primary"
            disabled={!valid || (!!item && !dirty)}
            onClick={() => command(item ? "update" : "issue")}
          >
            {item ? "保存验证器" : "签发凭据"}
          </Button>
        </div>
      )}
      {item && (
        <>
          {(
            [
              ["当前凭据", item.credentialId, item.lastUsedAt],
              ["上一凭据", item.previousCredentialId, item.previousLastUsedAt],
            ] as const
          ).map(
            ([label, id, used]) =>
              id && (
                <div className="app-fields" key={id}>
                  <Identifier name={label} id={id} />
                  <span>上次使用 · {used ? new Date(used).toLocaleString() : "无记录"}</span>
                  {!item.revoked && (id !== item.previousCredentialId || item.overlapping) && (
                    <div>
                      <Button
                        disabled={dirty}
                        danger
                        onClick={() => command("revokeCredential", id)}
                      >
                        撤销{label}
                      </Button>
                    </div>
                  )}
                </div>
              )
          )}
          {item.retireAt && <span>上一凭据截止 · {new Date(item.retireAt).toLocaleString()}</span>}
          {editable && (
            <>
              <fieldset disabled={dirty}>
                <legend>凭据管理</legend>
                {item.credentialId && !item.overlapping && (
                  <label>
                    轮换重叠期（分钟）
                    <Input
                      type="number"
                      min={1}
                      max={1440}
                      value={minutes}
                      onChange={(e) => change(e.target.value)}
                    />
                  </label>
                )}
                <div className="app-actions">
                  {(!item.overlapping || !item.credentialId) && (
                    <Button onClick={() => command("issue")}>{titles.issue}</Button>
                  )}
                  {item.credentialId && !item.overlapping && (
                    <Button
                      disabled={
                        !Number.isInteger(Number(minutes)) ||
                        Number(minutes) < 1 ||
                        Number(minutes) > 1440
                      }
                      onClick={() => command("stage")}
                    >
                      分阶段轮换
                    </Button>
                  )}
                  {item.overlapping && (
                    <>
                      <Button onClick={() => command("finish")}>提前结束轮换</Button>
                      {item.credentialId && (
                        <Button onClick={() => command("cancel")}>取消轮换</Button>
                      )}
                    </>
                  )}
                </div>
              </fieldset>
            </>
          )}
          {!item.revoked && (
            <div>
              <Button disabled={dirty} danger onClick={() => command("revoke")}>
                撤销验证器
              </Button>
            </div>
          )}
        </>
      )}
      {feedback}
    </div>
  )
}

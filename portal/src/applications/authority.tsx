import { Alert, Button, Input, Radio, Select, Tag } from "antd"
import { useState } from "react"
import { type Scope, Identifier, useQuery, useReview, uuid } from "./tasks.tsx"
import type { Models, Query } from "./transport.ts"
import { listOwnedOIDCApplications } from "./registration.ts"
import { getOIDCUse, listOIDCUses } from "./uses.ts"
import { useProviders } from "./providers.tsx"
import * as api from "./identities.ts"

type Assignment = Models["ApplicationIdentity"]
type Target = Scope & { clientId: string; organizationName?: string }
const levels = { none: "无权限", search: "仅搜索", provision: "搜索和添加成员" }

export function Authority(props: Scope) {
  const { organizationId, workspace } = props
  const [value, set] = useState("")
  const [id, choose] = useState("")
  const { data, status } = useQuery(workspace, organizationId, listOIDCUses(organizationId))
  const owned = useQuery(workspace, organizationId, listOwnedOIDCApplications(organizationId))
  const choices = data?.items.filter((app) =>
    app.ownerOrganizationId !== organizationId
      ? app.use === "enabled"
      : owned.data?.items.some((o) => o.clientId === app.clientId && o.clientCredentials)
  )
  return (
    <>
      <h2>应用身份</h2>
      <div className="app-fields">
        <label>
          本组织使用的应用
          <Select
            aria-label="本组织使用的应用"
            style={{ minWidth: 0, width: "100%" }}
            showSearch={{ optionFilterProp: "label" }}
            placeholder="按名称或 ID 选择"
            value={choices?.find((i) => i.clientId === value)?.clientId ?? null}
            options={choices?.map((i) => ({
              value: i.clientId,
              label: i.displayName + " · " + i.clientId,
            }))}
            onChange={(v) => {
              set(v)
              choose("")
            }}
          />
        </label>
        {status}
        {owned.status}
        <label>
          应用 ID
          <Input
            name="clientId"
            value={value}
            onChange={(e) => {
              set(e.target.value.trim())
              choose("")
            }}
          />
        </label>
        <div>
          <Button disabled={!uuid.test(value)} type="primary" onClick={() => choose(value)}>
            查询身份
          </Button>
        </div>
      </div>
      {id && (
        <Details
          {...props}
          key={id}
          clientId={id}
          organizationName={owned.data?.organizations.find((o) => o.id === organizationId)?.displayName}
        />
      )}
    </>
  )
}

type View = { identity?: Assignment; app?: Models["OIDCUse"] }
function Details(props: Target) {
  const { organizationId: org, workspace, clientId: id } = props
  const system = workspace.session.actor.platform && workspace.session.actor.organizationId === org
  const load: Query<View> = async (csrf, signal) => {
    const item = await api.getApplicationIdentity(org, id)(csrf, signal)
    if (item.error && item.error.status !== 404) return { error: item.error }
    const use = await getOIDCUse(org, id)(csrf, signal)
    if (!use.data && (!item.data || use.error?.status !== 404)) return { error: use.error }
    return { data: { identity: item.data, app: use.data } }
  }
  const { data, status, reload } = useQuery(workspace, id, load)
  const { review, feedback } = useReview(workspace)
  if (!data) return status
  const { identity: record, app } = data
  const details = (
    <>
      <Identifier name={app?.displayName ?? "应用"} id={id} />
      {app && <Identifier name={"发布组织 · " + app.ownerName} id={app.ownerOrganizationId} />}
      <Identifier
        name={props.organizationName ? "授权组织 · " + props.organizationName : "授权组织"}
        id={org}
      />
    </>
  )
  function assignment(admin: boolean) {
    const enable = !(admin ? record?.assigned : record?.directoryProvisioning)
    const title = admin
      ? enable
        ? "授予管理员权限"
        : "撤销管理员权限"
      : enable
        ? "授权现有钉钉连接"
        : "撤销批量授权"
    review(
      title,
      <div className="app-fields">
        {details}
        <strong className="app-danger">
          {admin
            ? enable
              ? system
                ? "此应用将拥有平台管理员权限。"
                : "此应用将拥有组织管理员权限。"
              : "应用将失去管理员权限，独立授予的权限将保留。"
            : enable
              ? "将对现有全部钉钉连接授予搜索和添加成员权限，覆盖原有直接授权。"
              : "将移除此应用在本组织所有钉钉连接上的通讯录授权，包括单独配置的搜索或导入权限。"}
        </strong>
      </div>,
      admin
        ? api.setApplicationAdministrator(org, id, { enabled: enable })
        : api.setDirectoryProvisioning(org, id, { enabled: enable }),
      load,
      (current) => JSON.stringify(current) === JSON.stringify(data),
      reload
    )
  }
  return (
    <div className="app-fields">
      {details}
      {feedback}
      {app && !app.enabled && <Alert type="warning" title="应用已停用" />}
      {record ? <Identifier name="应用身份 ID" id={record.id} /> : <Tag>未分配应用身份</Tag>}
      <div className="app-actions">
        <Button onClick={reload}>重新查询</Button>
        <Button danger onClick={() => assignment(true)} disabled={!record?.assigned && !app?.enabled}>
          {record?.assigned ? "撤销管理员权限" : "授予管理员权限"}
        </Button>
        {!system && (
          <Button
            disabled={!record?.directoryProvisioning && !app?.enabled}
            onClick={() => assignment(false)}
          >
            {record?.directoryProvisioning ? "撤销批量授权" : "授权现有钉钉连接"}
          </Button>
        )}
      </div>
      {!system && (
        <>
          {record?.assigned && (
            <Alert
              showIcon
              type="warning"
              title="应用还拥有管理员权限，撤销直接授权后仍可通过管理员权限访问通讯录。"
            />
          )}
          <Sources {...props} clientName={app?.displayName} created={record ? undefined : reload} />
        </>
      )}
    </div>
  )
}

type SourceTarget = Target & { clientName?: string; created?: () => void }
function Sources(props: SourceTarget) {
  const { data, status } = useProviders(props)
  const [id, set] = useState<string>()
  const provider = data?.items.find((row) => row.id === id)
  return (
    <fieldset>
      <legend>身份源直接授权</legend>
      {status}
      {data &&
        (!data.items.length ? (
          <span>暂无身份源</span>
        ) : (
          <Select
            aria-label="身份源"
            style={{ minWidth: 0, width: "100%" }}
            placeholder="选择身份源"
            value={id}
            showSearch={{ optionFilterProp: "label" }}
            options={data.items.map((p) => ({
              value: p.id,
              label: p.displayName + " · " + (p.type === "dingtalk" ? "钉钉" : "飞书") + " · " + p.id,
            }))}
            onChange={set}
          />
        ))}
      {provider && <Source {...props} key={provider.id} provider={provider} />}
    </fieldset>
  )
}
function Source({
  workspace,
  clientId: id,
  organizationId: org,
  provider,
  created,
  clientName,
  organizationName,
}: SourceTarget & { provider: Models["IdentityProvider"] }) {
  const load = api.getDirectoryAccess(org, id, provider.id)
  const { data, status, reload } = useQuery(workspace, provider.id, load)
  const { review, feedback } = useReview(workspace)
  const [level, set] = useState<keyof typeof levels>()
  const access = level ?? data?.access
  return (
    <>
      {status}
      {data && access && (
        <>
          <Identifier name={provider.displayName} id={provider.id} />
          {!provider.enabled && <Alert type="warning" title="身份源已停用" />}
          <Radio.Group
            options={Object.entries(levels).map(([value, label]) => ({ value, label }))}
            value={access}
            onChange={(e) => set(e.target.value)}
          />
          <div>
            <Button
              disabled={access === data.access}
              onClick={() =>
                review(
                  "更改身份源授权",
                  <>
                    <Identifier name={clientName ?? "应用 ID"} id={id} />
                    <Identifier name={organizationName ?? "授权组织"} id={org} />
                    <Identifier name={provider.displayName} id={provider.id} />
                    <p>
                      {levels[data.access]} → {levels[access]}
                    </p>
                  </>,
                  api.setDirectoryAccess(org, id, provider.id, { access }),
                  load,
                  (current) => current.access === data.access,
                  () => {
                    set(undefined)
                    if (created) created()
                    else reload()
                  }
                )
              }
            >
              核对授权
            </Button>
          </div>
        </>
      )}
      {feedback}
    </>
  )
}

import { Alert, Button, Checkbox, Input, Modal, Radio, Table, Tag, Typography, Badge } from "antd"
import { PlusOutlined, SearchOutlined } from "@ant-design/icons"
import { useState } from "react"
import * as api from "./registration.ts"
import type { Models } from "./transport.ts"
import {
  EnrollmentAddress,
  Identifier,
  lines,
  OneTimeSecret,
  type Scope,
  useQuery,
  useReview,
} from "./tasks.tsx"
import { registrationError } from "./registration-values.ts"
import { DirectoryButton } from "./directory.tsx"
import { ServiceKeys } from "./service-keys.tsx"

type App = Models["OIDCApplication"]
type Directory = Models["OIDCApplicationList"]
type Registration = Models["OIDCRegistration"]
type Panel = { mode: "add" } | { mode: "details" | "edit"; app: App }

function audience(app: App) {
  return app.system
    ? "系统应用"
    : app.subjectKind === "factor"
      ? "认证因子"
      : app.audience === "enrollable"
        ? "允许接入"
        : "仅本组织"
}

export function Registrations({ workspace, organizationId, global }: Scope & { global?: boolean }) {
  const [search, setSearch] = useState("")
  const [panel, setPanel] = useState<Panel>()
  const [secret, setSecret] = useState<Models["OIDCApplicationSecret"]>()
  const load = global ? api.listOIDCApplications() : api.listOwnedOIDCApplications(organizationId)
  const { data, status, reload } = useQuery(workspace, global ? "all" : organizationId, load)
  const { feedback, review } = useReview(workspace)
  const item = panel && "app" in panel ? panel.app : undefined
  const filter = search.trim().toLowerCase()
  const records = data?.items.filter((app) =>
    [app.displayName, app.clientId, app.ownerOrganizationId].some((field) =>
      field.toLowerCase().includes(filter)
    )
  )
  const label = (id: string) => data?.organizations.find((org) => org.id === id)?.displayName
  function done() {
    setPanel(undefined)
    reload()
  }
  function showSecret(value: Models["OIDCApplicationSecret"]) {
    done()
    setSecret(value)
  }
  const same = (app: App) => (list: Directory) =>
    list.items.some(
      (current) =>
        current.clientId === app.clientId &&
        current.ownerOrganizationId === app.ownerOrganizationId &&
        current.revision === app.revision
    )

  function save(body: Registration) {
    const details = (
      <div className="app-preview">
        <Identifier
          name={body.displayName}
          id={item?.clientId ?? (global ? "系统组织" : organizationId)}
        />
        {body.redirectUris?.map((uri, i) => (
          <code key={i}>{uri}</code>
        ))}
        {body.preauthorized && <strong className="app-danger">登录将跳过用户确认</strong>}
        {body.clientCredentials && <strong>允许无用户登录的客户端凭据模式</strong>}
        {item &&
          ((item.refresh && !body.refresh) ||
            (item.sessionRefresh && !body.sessionRefresh) ||
            body.grantIdleMinutes !== (item.grantIdleMinutes ?? 0) ||
            body.grantMaxAgeMinutes !== (item.grantMaxAgeMinutes ?? 0)) && (
            <span className="app-danger">更改续期或授权时限可能使已有授权失效。</span>
          )}
      </div>
    )
    if (!item) {
      review(
        "注册 OIDC 应用",
        details,
        global
          ? api.createOIDCApplication(body)
          : api.createOwnedOIDCApplication(organizationId, body),
        load,
        () => true,
        showSecret
      )
    } else {
      const change = { ...body, expectedRevision: item.revision }
      review(
        "更新 OIDC 应用",
        details,
        global
          ? api.updateOIDCApplication(item.clientId, change)
          : api.updateOwnedOIDCApplication(organizationId, item.clientId, change),
        load,
        same(item),
        done
      )
    }
  }
  function rotate(app: App) {
    const body = { expectedRevision: app.revision }
    review(
      "轮换密钥",
      <>
        <Identifier name={app.displayName} id={app.clientId} />
        <p className="app-danger">旧密钥将立即失效，请及时更新应用配置。</p>
      </>,
      global
        ? api.rotateOIDCSecret(app.clientId, body)
        : api.rotateOwnedOIDCSecret(organizationId, app.clientId, body),
      load,
      same(app),
      showSecret
    )
  }
  function toggle(app: App) {
    const body = { expectedRevision: app.revision, enabled: !app.enabled }
    const details = (
      <>
        <Identifier name={app.displayName} id={app.clientId} />
        {app.enabled && <p className="app-danger">所有使用组织将失去该应用的访问权限。</p>}
      </>
    )
    if (global)
      review(
        app.enabled ? "停用应用" : "启用应用",
        details,
        api.updateOIDCApplication(app.clientId, body),
        load,
        same(app),
        done
      )
    else
      review(
        app.enabled ? "停用应用" : "启用应用",
        details,
        api.setOIDCStatus(organizationId, app.clientId, body),
        load,
        same(app),
        done
      )
  }
  function publish(app: App) {
    const open = app.audience !== "enrollable"
    review(
      open ? "允许其他组织接入" : "改为仅本组织",
      <>
        <Identifier name={app.displayName} id={app.clientId} />
        {!open && <p className="app-danger">其他组织的接入和关联授权将撤销，重新开放不会恢复。</p>}
      </>,
      api.setOIDCAudience(app.ownerOrganizationId, app.clientId, {
        expectedRevision: app.revision,
        audience: open ? "enrollable" : "ownerOnly",
      }),
      api.getOIDCAudience(app.ownerOrganizationId, app.clientId),
      (current) => current.clientId === app.clientId && current.revision === app.revision,
      done
    )
  }
  return (
    <>
      <div className="app-toolbar">
        <Input
          prefix={<SearchOutlined />}
          aria-label="搜索应用名称或 ID"
          placeholder="搜索应用名称或 ID"
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          style={{ width: "18rem" }}
        />
        <div className="app-actions">
          <Button onClick={reload}>刷新</Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            disabled={!data}
            onClick={() => setPanel({ mode: "add" })}
          >
            {global ? "在系统组织注册" : "添加 OIDC 应用"}
          </Button>
        </div>
      </div>
      {status}
      {feedback}
      {records && (
        <Table<App>
          rowKey="clientId"
          size="middle"
          dataSource={records}
          scroll={{ x: 720 }}
          pagination={{ hideOnSinglePage: true }}
          locale={{ emptyText: filter ? "未找到应用" : "尚未注册应用" }}
          columns={[
            {
              title: "应用名称",
              key: "name",
              render: (_, app) => (
                <Typography.Link onClick={() => setPanel({ mode: "details", app })}>
                  {app.displayName}
                </Typography.Link>
              ),
            },
            {
              title: "应用 ID",
              key: "id",
              render: (_, app) => (
                <Typography.Text copyable={{ text: app.clientId }} title={app.clientId}>
                  {app.clientId.slice(0, 8)}…{app.clientId.slice(-4)}
                </Typography.Text>
              ),
            },
            {
              title: "所属组织",
              key: "org",
              hidden: !global,
              render: (_, app) => label(app.ownerOrganizationId) || app.ownerOrganizationId,
            },
            { title: "接入范围", key: "type", render: (_, app) => <Tag>{audience(app)}</Tag> },
            {
              title: "状态",
              key: "status",
              render: (_, app) => (
                <Badge
                  status={app.enabled ? "success" : "default"}
                  text={app.enabled ? "已启用" : "已停用"}
                />
              ),
            },
            {
              title: "操作",
              key: "details",
              render: (_, app) => (
                <Button
                  type="link"
                  size="small"
                  aria-label={"查看 " + app.displayName}
                  onClick={() => setPanel({ mode: "details", app })}
                >
                  查看详情
                </Button>
              ),
            },
          ]}
        />
      )}
      {panel && data && (
        <Modal
          open
          width={680}
          title={
            panel.mode === "add"
              ? "添加 OIDC 应用"
              : panel.mode === "edit"
                ? "编辑 OIDC 应用"
                : "应用详情"
          }
          onCancel={() => setPanel(undefined)}
          footer={null}
        >
          {panel.mode === "details" ? (
            <div className="app-fields">
              <Identifier name={panel.app.displayName} id={panel.app.clientId} />
              <Identifier
                name={label(panel.app.ownerOrganizationId) ?? "所属组织"}
                id={panel.app.ownerOrganizationId}
              />
              <span>
                {audience(panel.app)} · {panel.app.enabled ? "已启用" : "已停用"} · 修订{" "}
                {panel.app.revision}
              </span>
              <code>Issuer　{data.issuer}</code>
              <Identifier name="Discovery" id={data.issuer + "/.well-known/openid-configuration"} />
              {panel.app.audience === "enrollable" && (
                <EnrollmentAddress protocol="oidc" id={panel.app.clientId} />
              )}
              {!!panel.app.redirectUris?.length && (
                <span>
                  授权空闲 ·{" "}
                  {panel.app.grantIdleMinutes ? panel.app.grantIdleMinutes + " 分钟" : "默认"}
                  　最长 ·{" "}
                  {panel.app.grantMaxAgeMinutes ? panel.app.grantMaxAgeMinutes + " 分钟" : "默认"}
                </span>
              )}
              {panel.app.postLogoutRedirectUris?.map((uri) => (
                <Identifier key={uri} name="登出回调" id={uri} />
              ))}
              {panel.app.accountReturnUris?.map((uri) => (
                <Identifier key={uri} name="账号返回" id={uri} />
              ))}
              {panel.app.backchannelLogoutUri && (
                <Identifier name="后通道登出" id={panel.app.backchannelLogoutUri} />
              )}
              {!!panel.app.redirectUris?.length && (
                <div>
                  登录回调地址
                  <br />
                  {panel.app.redirectUris.join(" · ")}
                </div>
              )}
              <span>
                {panel.app.clientCredentials ? "允许客户端凭据" : "未启用客户端凭据"} ·{" "}
                {panel.app.sessionRefresh
                  ? "会话内续期"
                  : panel.app.refresh
                    ? "离线续期"
                    : "不可续期"}
              </span>
              {!panel.app.system && panel.app.clientCredentials && (
                <ServiceKeys workspace={workspace} organizationId={panel.app.ownerOrganizationId} id={panel.app.clientId} />
              )}
              {!panel.app.system && (global || panel.app.subjectKind === "member") && (
                <div className="app-actions">
                  <Button type="primary" onClick={() => setPanel({ ...panel, mode: "edit" })}>
                    编辑
                  </Button>
                  <Button onClick={() => rotate(panel.app)}>轮换密钥</Button>
                  {panel.app.clientCredentials && panel.app.subjectKind === "member" && (
                    <DirectoryButton
                      workspace={workspace}
                      organizationId={panel.app.ownerOrganizationId}
                      clientId={panel.app.clientId}
                    />
                  )}
                  {panel.app.audience && (
                    <Button onClick={() => publish(panel.app)}>
                      {panel.app.audience === "enrollable" ? "停止开放" : "允许接入"}
                    </Button>
                  )}
                  <Button danger={panel.app.enabled} onClick={() => toggle(panel.app)}>
                    {panel.app.enabled ? "停用" : "启用"}
                  </Button>
                </div>
              )}
            </div>
          ) : (
            <Editor app={item} rules={data} platform={!!global} save={save} />
          )}
        </Modal>
      )}
      {secret && (
        <OneTimeSecret
          label={secret.application.displayName}
          id={secret.application.clientId}
          secret={secret.clientSecret}
          close={() => setSecret(undefined)}
        />
      )}
    </>
  )
}

function Editor({
  app,
  rules,
  platform,
  save,
}: {
  app?: App
  rules: Directory
  platform: boolean
  save: (body: Registration) => void
}) {
  const [error, setError] = useState("")
  const [mode, setMode] = useState(
    app?.sessionRefresh ? "session" : app?.refresh ? "offline" : "disabled"
  )
  const evidence = platform && (!app || app.subjectKind === "member")
  return (
    <form
      className="app-fields"
      onSubmit={(event) => {
        event.preventDefault()
        const form = new FormData(event.currentTarget)
        const field = (name: string) => String(form.get(name) ?? "").trim()
        const body: Registration = {
          displayName: field("displayName"),
          redirectUris: lines(field("redirectUris")),
          accountReturnUris: lines(field("accountReturnUris")),
          postLogoutRedirectUris: lines(field("postLogoutRedirectUris")),
          clientCredentials: form.has("clientCredentials"),
          backchannelLogoutUri: field("backchannelLogoutUri"),
          backchannelLogoutSessionRequired:
            !!field("backchannelLogoutUri") && form.has("sessionRequired"),
          grantIdleMinutes: Number(field("idle")),
          grantMaxAgeMinutes: Number(field("maximum")),
          refresh: mode === "offline",
          sessionRefresh: mode === "session",
          ...(platform ? { preauthorized: form.has("preauthorized") } : {}),
          ...(evidence
            ? { evidenceScope: field("scope"), evidenceAudience: field("audience") }
            : {}),
        }
        const message = registrationError(body, rules, app?.redirectUris)
        setError(message)
        if (!message) save(body)
      }}
    >
      <label>
        应用名称
        <Input required maxLength={128} name="displayName" defaultValue={app?.displayName} />
      </label>
      <Checkbox name="clientCredentials" defaultChecked={app?.clientCredentials}>
        允许客户端凭据模式
      </Checkbox>
      <label>
        登录回调地址（每行一个）
        <Input.TextArea name="redirectUris" defaultValue={app?.redirectUris?.join("\n")} />
      </label>
      <label>
        登出返回地址（每行一个）
        <Input.TextArea
          name="postLogoutRedirectUris"
          defaultValue={app?.postLogoutRedirectUris?.join("\n")}
        />
      </label>
      <label>
        账号返回地址（每行一个）
        <Input.TextArea
          name="accountReturnUris"
          defaultValue={app?.accountReturnUris?.join("\n")}
        />
      </label>
      <label>
        后通道登出地址
        <Input name="backchannelLogoutUri" defaultValue={app?.backchannelLogoutUri} />
      </label>
      <Checkbox name="sessionRequired" defaultChecked={app?.backchannelLogoutSessionRequired}>
        后通道登出要求会话 ID
      </Checkbox>
      <fieldset>
        <legend>令牌续期</legend>
        <Radio.Group
          value={mode}
          onChange={(event) => setMode(event.target.value)}
          options={[
            { value: "disabled", label: "不允许" },
            { value: "session", label: "会话内续期" },
            { value: "offline", label: "离线续期" },
          ]}
        />
      </fieldset>
      <div className="app-grid">
        <label>
          空闲时限（分钟）
          <Input type="number" min={0} name="idle" defaultValue={app?.grantIdleMinutes} />
        </label>
        <label>
          绝对时限（分钟）
          <Input type="number" min={0} name="maximum" defaultValue={app?.grantMaxAgeMinutes} />
        </label>
      </div>
      {platform && (
        <Checkbox name="preauthorized" defaultChecked={app?.preauthorized}>
          跳过用户确认
        </Checkbox>
      )}
      {evidence && (
        <div className="app-grid">
          <label>
            凭据范围
            <Input name="scope" defaultValue={app?.evidenceScope} />
          </label>
          <label>
            凭据接收方
            <Input name="audience" defaultValue={app?.evidenceAudience} />
          </label>
        </div>
      )}
      {error && <Alert showIcon type="error" title={error} />}
      <Button htmlType="submit" type="primary">
        核对设置
      </Button>
    </form>
  )
}

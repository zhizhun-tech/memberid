import { Alert, Badge, Button, Checkbox, Grid, Input, Select, Table, Typography } from "antd"
import { PlusOutlined } from "@ant-design/icons"
import { useState } from "react"
import {
  client,
  headers,
  organization,
  useRead,
  useReview,
  type Scope,
  type People,
} from "./people.tsx"

export const providers = `${organization}/providers` as const
const source = `${providers}/{kind}/{providerId}` as const
const credentials = `${organization}/dingtalk-application` as const
type Provider = People["IdentityProvider"]
type Kind = Provider["type"]
type Target = Scope & { item: Provider; back: () => void }
const kinds = { dingtalk: "钉钉", feishu: "飞书" }
const usernameSources = {
  none: "不设置",
  jobNumber: "工号",
  email: "邮箱",
  enterpriseEmail: "企业邮箱",
}
const workLabels = { employeeId: "工号", department: "主部门", jobTitle: "职位", employeeHireDate: "入职日期" }
const nameSources = { none: "本地管理", name: "通讯录姓名", englishName: "英文名" }
const emailSources = { none: "本地管理", email: "通讯录邮箱", enterpriseEmail: "企业邮箱" }
const authorization: Record<string, string> = {
  verified: "已验证",
  active: "已授权",
  authorized: "已授权",
  revoked: "已撤销",
  unknown: "未知",
}
type View =
  | { mode: "edit"; item?: Provider }
  | { mode: "credentials"; item?: Provider }
  | { mode: "detail"; item: Provider }

export default function Providers(scope: Scope) {
  const { workspace, organizationId } = scope
  const compact = !Grid.useBreakpoint().md
  const [view, setView] = useState<View>()
  const { data, status, reload } = useRead(workspace, organizationId, (signal) =>
    client.GET(providers, {
      params: { header: headers(workspace), path: { organizationId } },
      signal,
    })
  )
  function back() {
    setView(undefined)
    reload()
  }
  const ding = data?.items.filter((item) => item.type === "dingtalk") ?? []
  const single = ding.length <= 1
  return (
    <div className="people-section">
      <div className="people-title">
        {view ? (
          <Button onClick={back}>返回身份源列表</Button>
        ) : (
          <Typography.Title level={4}>身份源管理</Typography.Title>
        )}
        {data && !view && (
          <div className="people-tools">
            {single && (
              <Button onClick={() => setView({ mode: "credentials", item: ding[0] })}>
                钉钉应用凭据
              </Button>
            )}
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={() => setView({ mode: "edit" })}
            >
              新建身份源
            </Button>
          </div>
        )}
      </div>
      {status}
      {data &&
        (!view ? (
          <div className="people-section">
            <Table
              rowKey="id"
              dataSource={data.items}
              size="middle"
              pagination={false}
              scroll={compact ? undefined : { x: 700 }}
              locale={{ emptyText: "暂无身份源" }}
              columns={[
                {
                  key: "name",
                  title: "身份源名称",
                  render: (_, item) => (
                    <Typography.Link onClick={() => setView({ mode: "detail", item })}>
                      {item.displayName}
                    </Typography.Link>
                  ),
                },
                {
                  key: "type",
                  responsive: ["sm"],
                  title: "平台",
                  render: (_, item) => kinds[item.type],
                },
                {
                  key: "client",
                  responsive: ["lg"],
                  title: "应用 ID",
                  render: (_, item) => <Typography.Text copyable>{item.clientId}</Typography.Text>,
                },
                {
                  key: "enabled",
                  title: "状态",
                  render: (_, item) => (
                    <Badge
                      status={item.enabled ? "success" : "default"}
                      text={item.enabled ? "已启用" : "已停用"}
                    />
                  ),
                },
                {
                  key: "auth",
                  responsive: ["md"],
                  title: "授权状态",
                  render: (_, item) =>
                    authorization[item.authorizationStatus] ?? item.authorizationStatus,
                },
                {
                  key: "action",
                  title: "操作",
                  render: (_, item) => (
                    <Button
                      type="link"
                      size="small"
                      onClick={() => setView({ mode: "detail", item })}
                    >
                      {compact ? "详情" : "查看身份源"}
                    </Button>
                  ),
                },
              ]}
            />
          </div>
        ) : view.mode === "credentials" ? (
          <DingTalk {...scope} back={back} item={view.item} />
        ) : view.mode === "edit" ? (
          <Edit {...scope} directory={data} item={view.item} back={back} />
        ) : (
          <>
            <div className="people-section">
              <div className="people-title">
                <h3>
                  {view.item.displayName} · {kinds[view.item.type]}
                </h3>
                <Button onClick={() => setView({ mode: "edit", item: view.item })}>
                  编辑身份源
                </Button>
              </div>
              <p>
                身份源 ID　{view.item.id} · 版本 {view.item.revision}
              </p>
              <p>应用 ID　{view.item.clientId}</p>
              <p>租户 ID　{view.item.tenantId}</p>
              <p>
                {view.item.enabled ? "已启用" : "已停用"} ·{" "}
                {authorization[view.item.authorizationStatus] ?? view.item.authorizationStatus}
              </p>
              <Settings item={view.item} />
              <Callbacks directory={data} kind={view.item.type} />
            </div>
            <Checks {...scope} item={view.item} />
            <Deletion {...scope} item={view.item} back={back} />
          </>
        ))}
    </div>
  )
}

function Settings({
  item,
}: {
  item: Pick<
    Provider,
    "autoCreateMembers" | "autoReactivateMembers" | "usernameSource" | "rejectMissingUsername" | "profileMapping"
  >
}) {
  return (
    <>
      <p>成员姓名　{nameSources[item.profileMapping?.displayName ?? "none"]}</p>
      <p>成员邮箱　{emailSources[item.profileMapping?.email ?? "none"]}</p>
      <p>同步工作资料　{item.profileMapping?.workFields?.map((field) => workLabels[field]).join("、") || "无"}</p>
      <p>
        初始用户名　{usernameSources[item.usernameSource]}{" "}
        {item.rejectMissingUsername && " · 缺失时拒绝创建"}
      </p>
      <p>
        自动创建成员　{item.autoCreateMembers ? "开启" : "关闭"} · 自动恢复在职　
        {item.autoReactivateMembers ? "开启" : "关闭"}
      </p>
    </>
  )
}

function Callbacks({ directory, kind }: { directory: People["ProviderList"]; kind: Kind }) {
  const feishu = kind === "feishu"
  return (
    <details className="people-event">
      <summary>回调地址和所需权限</summary>
      <p>
        登录回调　<code>{feishu ? directory.feishuCallback : directory.dingTalkCallback}</code>
      </p>
      <p>
        账号绑定回调　
        <code>{feishu ? directory.feishuLinkCallback : directory.dingTalkLinkCallback}</code>
      </p>
      <p>
        权限　
        {feishu ? "用户身份、通讯录基本信息、受雇信息" : "openid corpid、用户资料、员工通讯录"}
      </p>
    </details>
  )
}

async function current(
  { workspace, organizationId }: Scope,
  item: Provider | undefined,
  signal: AbortSignal
) {
  const { data } = await client.GET(providers, {
    params: { path: { organizationId }, header: headers(workspace) },
    signal,
  })
  return (
    !!data &&
    (!item ||
      data.items.some(
        (row) => row.id === item.id && row.revision === item.revision && row.type === item.type
      ))
  )
}

type Editor = Scope & { item?: Provider; back: () => void }
function Edit(props: Editor & { directory: People["ProviderList"] }) {
  const { workspace, organizationId, directory, item, back } = props
  const system =
    workspace.session.actor.platform && workspace.session.actor.organizationId === organizationId
  const [kind, pick] = useState<Kind>(item?.type ?? "dingtalk")
  const [displayName, name] = useState(item?.displayName ?? "")
  const [tenantId, tenant] = useState(item?.tenantId ?? "")
  const [clientId, app] = useState(item?.clientId ?? "")
  const [secret, change] = useState("")
  const [callbackToken, token] = useState("")
  const [encryptionKey, key] = useState("")
  const [events, setEvents] = useState(item?.directoryEventsEnabled ?? false)
  const callbackKey = kind === "feishu" ? "Encrypt Key" : "AES Key"
  const replaceCallback = !!callbackToken || !!encryptionKey
  const [enabled, enable] = useState(item?.enabled ?? true)
  const [email, setEmail] = useState<keyof typeof emailSources>(item?.profileMapping?.email ?? "none")
  const [nameSource, setNameSource] = useState<keyof typeof nameSources>(
    item?.profileMapping?.displayName ?? "none"
  )
  const savedFields = item?.profileMapping?.workFields ?? []
  const [workFields, setWorkFields] = useState<(keyof typeof workLabels)[]>(savedFields)
  const profileMapping = { revision: item?.profileMapping?.revision ?? 0, email, displayName: nameSource, workFields }
  const changedMapping =
    workFields.length !== savedFields.length || workFields.some((key) => !savedFields.includes(key)) ||
    email !== (item?.profileMapping?.email ?? "none") ||
    nameSource !== (item?.profileMapping?.displayName ?? "none")
  const [usernameSource, select] = useState<Provider["usernameSource"]>(
    item?.usernameSource ?? "none"
  )
  const [reject, setReject] = useState(item?.rejectMissingUsername ?? false)
  const [autoCreateMembers, create] = useState(item?.autoCreateMembers ?? false)
  const [autoReactivateMembers, reactivate] = useState(item?.autoReactivateMembers ?? false)
  const { review, feedback } = useReview(workspace)
  const ready =
    !!displayName.trim() && !!clientId.trim() && !!tenantId.trim() && (!!item || !!secret) &&
    (!replaceCallback || (!!callbackToken.trim() && (kind === "feishu" ? !!encryptionKey.trim() : encryptionKey.length === 43)))
  function save() {
    const body = {
      displayName: displayName.trim(),
      clientId: clientId.trim(),
      tenantId: tenantId.trim(),
      usernameSource,
      enabled,
      rejectMissingUsername: usernameSource !== "none" && reject,
      autoCreateMembers,
      autoReactivateMembers,
    }
    const path = { organizationId, kind }
    review({
      title: item ? "保存身份源" : "新建身份源",
      details: (
        <>
          <strong>
            {body.displayName} · {kinds[kind]} · {enabled ? "启用" : "停用"}
          </strong>
          <p>组织 ID　{organizationId}</p>
          <p>
            {body.clientId} · {body.tenantId}
          </p>
          <Settings item={{ ...body, profileMapping }} />
          {changedMapping && (workFields.length > 0 || email !== "none" || nameSource !== "none") && (
            <Alert type="warning" title="同步可能覆盖由此身份源管理的成员资料。" />
          )}
          {replaceCallback && <Alert type="warning" title="保存后仅新回调凭据有效。请同步更新企业应用的事件订阅配置。" />}
          {item && secret && <Alert type="warning" title="将替换已保存的应用密钥。" />}
          {item?.enabled && !enabled && (
            <Alert type="warning" title="成员将不能通过该来源登录，相关会话和授权可能失效。" />
          )}
        </>
      ),
      check: (signal) => current(props, item, signal),
      send: (signal, c) =>
        item
          ? client.PUT(source, {
              params: { path: { ...path, providerId: item.id }, header: headers(workspace, c) },
              body: {
                ...body,
                expectedRevision: item.revision,
                clientSecret: secret || undefined,
                profileMapping: changedMapping ? profileMapping : undefined,
                directoryEventsEnabled: kind === "feishu" && events !== !!item.directoryEventsEnabled ? events : undefined,
                directoryCallback: replaceCallback ? {
                  expectedRevision: item.callbackRevision ?? 0,
                  token: callbackToken,
                  encryptionKey,
                } : undefined,
              },
              signal,
            })
          : client.POST(`${providers}/{kind}`, {
              params: { path, header: headers(workspace, c) },
              body: { ...body, clientSecret: secret },
              signal,
            }),
      done: back,
      failed: back,
    })
  }
  return (
    <div className="people-form">
      <h3>{item ? "编辑身份源" : "新建身份源"}</h3>
      <label className="people-label">
        类型
        <Select
          disabled={!!item || system}
          value={kind}
          onChange={(v) => {
            pick(v)
            app("")
            tenant("")
            change("")
          }}
          options={Object.entries(kinds).map(([value, label]) => ({ value, label }))}
        />
      </label>
      <label className="people-label">
        显示名称
        <Input maxLength={128} value={displayName} onChange={(e) => name(e.target.value)} />
      </label>
      <label className="people-label">
        {kind === "feishu" ? "租户 ID" : "企业 CorpID"}
        <Input readOnly={!!item} value={tenantId} onChange={(e) => tenant(e.target.value)} />
      </label>
      <label className="people-label">
        应用 ID
        <Input readOnly={!!item} value={clientId} onChange={(e) => app(e.target.value)} />
      </label>
      <label className="people-label">
        {item ? "新密钥（留空不变）" : "应用密钥"}
        <Input
          type="password"
          autoComplete="new-password"
          value={secret}
          onChange={(e) => change(e.target.value)}
        />
      </label>
      {item?.type === "feishu" && (
        <Checkbox checked={events} onChange={(e) => setEvents(e.target.checked)}>
          接收飞书通讯录事件
        </Checkbox>
      )}
      {item?.directoryCallbackUrl && (
        <>
          <label className="people-label">
            通讯录事件回调地址
            <Input readOnly value={item.directoryCallbackUrl} />
          </label>
          <label className="people-label">
            {kind === "feishu" ? "Verification Token" : "回调 Token"}{item.callbackRevision ? "（留空不变）" : ""}
            <Input.Password autoComplete="new-password" value={callbackToken} onChange={(e) => token(e.target.value)} />
          </label>
          <label className="people-label">
            {item.callbackRevision ? `新回调 ${callbackKey}（留空不变）` : `回调 ${callbackKey}`}
            <Input.Password autoComplete="new-password" value={encryptionKey} onChange={(e) => key(e.target.value)} />
          </label>
        </>
      )}
      <Checkbox checked={enabled} onChange={(e) => enable(e.target.checked)}>
        启用
      </Checkbox>
      {!system && (
        <>
          {item && (
            <label className="people-label">
              成员姓名
              <Select
                value={nameSource}
                onChange={setNameSource}
                options={Object.entries(nameSources)
                  .filter(([value]) => value !== "englishName" || kind === "feishu")
                  .map(([value, label]) => ({ value, label }))}
              />
            </label>
          )}
          {item && (
            <label className="people-label">
              成员邮箱
              <Select
                value={email}
                onChange={setEmail}
                options={Object.entries(emailSources).map(([value, label]) => ({ value, label }))}
              />
            </label>
          )}
          {item && (
            <label className="people-label">
              同步工作资料
              <Select
                mode="multiple"
                value={workFields}
                placeholder="全部本地管理"
                onChange={setWorkFields}
                options={Object.entries(workLabels).map(([value, label]) => ({ value, label }))}
              />
            </label>
          )}
          <label className="people-label">
            初始用户名
            <Select
              value={usernameSource}
              onChange={select}
              options={Object.entries(usernameSources).map(([value, label]) => ({ value, label }))}
            />
          </label>
          {usernameSource !== "none" && (
            <Checkbox checked={reject} onChange={(e) => setReject(e.target.checked)}>
              无法设置用户名时拒绝创建
            </Checkbox>
          )}
          <Checkbox checked={autoCreateMembers} onChange={(e) => create(e.target.checked)}>
            首次登录时自动创建成员
          </Checkbox>
          <Checkbox checked={autoReactivateMembers} onChange={(e) => reactivate(e.target.checked)}>
            核实重新入职后自动解除离职限制
          </Checkbox>
          {autoReactivateMembers && (
            <Alert type="warning" title="成员可能在人工复核前恢复访问，包括仍保留的管理员权限。" />
          )}
        </>
      )}
      <Callbacks directory={directory} kind={kind} />
      <Button type="primary" disabled={!ready} onClick={save}>
        保存身份源
      </Button>
      {feedback}
    </div>
  )
}

function DingTalk(props: Editor) {
  const { workspace, organizationId, item, back } = props
  const [corpId, corp] = useState(item?.tenantId ?? "")
  const [clientId, app] = useState(item?.clientId ?? "")
  const [clientSecret, change] = useState("")
  const { review, feedback } = useReview(workspace)
  const path = { organizationId }
  const { data, status } = useRead<{ revision: number; providerId?: string }>(
    workspace,
    organizationId,
    async (signal) => {
      const result = await client.GET(credentials, {
        params: { path, header: headers(workspace) },
        signal,
      })
      if (!item && result.error?.status === 404)
        return { data: { revision: 0, providerId: undefined } }
      return result
    }
  )
  const matches = data && data.providerId === item?.id && data.revision === (item?.revision ?? 0)
  return (
    <div className="people-form">
      <h3>钉钉应用凭据</h3>
      {status}
      {data && !matches && <Alert type="warning" title="连接已变化，请返回列表核对。" />}
      <label className="people-label">
        企业 CorpID
        <Input readOnly={!!item} value={corpId} onChange={(e) => corp(e.target.value)} />
      </label>
      <label className="people-label">
        应用 ID
        <Input readOnly={!!item} value={clientId} onChange={(e) => app(e.target.value)} />
      </label>
      <label className="people-label">
        应用密钥
        <Input
          type="password"
          autoComplete="new-password"
          value={clientSecret}
          onChange={(e) => change(e.target.value)}
        />
      </label>
      <Button
        disabled={!matches || !corpId.trim() || !clientId.trim() || !clientSecret}
        onClick={() =>
          data &&
          review({
            title: "保存钉钉应用凭据",
            details: (
              <>
                <strong>
                  {corpId} · {clientId}
                </strong>
                <p>组织 ID　{organizationId}</p>
                <Alert
                  type="warning"
                  title={item ? "将替换密钥，保留原有设置。" : "将新建并启用钉钉身份源。"}
                />
              </>
            ),
            check: (signal) => current(props, item, signal),
            send: (signal, c) =>
              client.PUT(credentials, {
                params: { path, header: headers(workspace, c) },
                body: {
                  expectedRevision: data.revision,
                  corpId: corpId.trim(),
                  clientId: clientId.trim(),
                  clientSecret,
                },
                signal,
              }),
            done: back,
            failed: back,
          })
        }
      >
        保存凭据
      </Button>
      {feedback}
    </div>
  )
}

function Checks(props: Omit<Target, "back">) {
  const { workspace, organizationId, item } = props
  const [query, edit] = useState("")
  const [credential, setCredential] = useState<People["ProviderCredentialCheck"]>()
  const [result, display] = useState<People["ProviderDirectoryCheck"]>()
  const { review, feedback } = useReview(workspace)
  const path = { organizationId, kind: item.type, providerId: item.id }
  const check = (signal: AbortSignal) => current(props, item, signal)
  const system =
    workspace.session.actor.platform && workspace.session.actor.organizationId === organizationId
  return (
    <div className="people-section">
      <Button
        onClick={() => {
          setCredential(undefined)
          review({
            title: "检查已保存凭据",
            details: (
              <p>
                {item.displayName} · {item.clientId}
              </p>
            ),
            check,
            send: (signal, c) =>
              client.POST(`${source}/check`, {
                params: { path, header: headers(workspace, c) },
                signal,
              }),
            done: setCredential,
          })
        }}
      >
        检查已保存凭据
      </Button>
      {credential && (
        <p role="status">
          {
            { accepted: "凭据有效", denied: "上游拒绝授权", unavailable: "暂时无法验证" }[
              credential.status
            ]
          }{" "}
          · 版本 {credential.revision} · {new Date(credential.checkedAt).toLocaleString()}
        </p>
      )}
      {feedback}
      {item.enabled && !system && (
        <>
          <div className="people-tools">
            <label className="people-label grow">
              员工姓名
              <Input
                maxLength={128}
                value={query}
                onChange={(e) => {
                  edit(e.target.value)
                  display(undefined)
                }}
              />
            </label>
            <Button
              disabled={!query.trim()}
              onClick={() => {
                display(undefined)
                review({
                  title: "检查通讯录",
                  details: (
                    <>
                      <p>
                        {item.displayName} · {query}
                      </p>
                      <Alert
                        type="warning"
                        title="若上游明确撤销授权，该身份源的登录和绑定可能受影响。"
                      />
                    </>
                  ),
                  check,
                  send: (signal, c) =>
                    client.POST(`${source}/directory-check`, {
                      params: { path, header: headers(workspace, c) },
                      body: { query: query.trim() },
                      signal,
                    }),
                  done: display,
                })
              }}
            >
              检查通讯录
            </Button>
          </div>
          {result && <DirectoryCheck result={result} />}
        </>
      )}
    </div>
  )
}

function DirectoryCheck({ result }: { result: People["ProviderDirectoryCheck"] }) {
  if ("credentials" in result)
    return (
      <div role="status">
        <p>检查时间　{new Date(result.checkedAt).toLocaleString()}</p>
        <p>
          凭据　{result.credentials} · 查询　{result.search} · 员工详情　{result.detail}
        </p>
        <p>
          身份核验　{result.identityStatus} · {result.sample}
        </p>
      </div>
    )
  return (
    <div role="status">
      {(["applicationToken", "employeeSearch", "employeeDetail", "departureRecords"] as const).map((key, i) => (
        <p key={key}>
          {["应用令牌", "员工查询", "员工详情", "离职记录"][i]}　{result[key]?.status ?? "unchecked"}{" "}
          {result[key]?.checkedAt && new Date(result[key].checkedAt).toLocaleString()}
        </p>
      ))}
      {result.departureRecords?.status === "denied" && (
        <Alert type="warning" title="请在钉钉开通通讯录基本数据读权限（Contact.Common.Read），以便核查漏收的离职通知。" />
      )}
      {result.match && <p>匹配　{result.match}</p>}
      {result.requestReference && <p>请求参考号　{result.requestReference}</p>}
    </div>
  )
}

function Deletion(props: Target) {
  const [show, preview] = useState(false)
  return (
    <div className="people-section">
      {show ? (
        <Impact {...props} cancel={() => preview(false)} />
      ) : (
        <Button danger onClick={() => preview(true)}>
          删除身份源
        </Button>
      )}
    </div>
  )
}

function Impact({
  workspace,
  organizationId,
  item,
  back,
  cancel,
}: Target & { cancel: () => void }) {
  const path = { organizationId, kind: item.type, providerId: item.id }
  const read = (signal: AbortSignal) =>
    client.GET(`${source}/deletion-impact`, {
      params: { path, header: headers(workspace) },
      signal,
    })
  const { data, status, reload } = useRead(workspace, item.id, read)
  const { review, feedback } = useReview(workspace)
  const details = data && (
    <>
      <strong>
        {data.organizationName} · {data.displayName}
      </strong>
      <p>组织 ID　{data.organizationId}</p>
      <p>身份源 ID　{data.providerId}</p>
      <p>
        影响 {data.affectedMembers} 名成员，{data.losingLastSignIn}{" "}
        人失去最后一种登录方式。剩余管理员 {data.remainingAdministrators} 人。
      </p>
      <Alert type="warning" title="将永久清除凭据、撤销绑定及相关会话和授权。" />
      {!!data.managedMembers && (
        <Alert
          type="warning"
          title={data.managedMembers + " 名由此来源管理的成员将被停用，全部登录方式失效。"}
        />
      )}
      {data.losesOwnAccess && <Alert type="warning" title="你将失去当前访问权限。" />}
      {data.losesLastAdministrator && <Alert type="error" title="将失去最后一名管理员。" />}
      {(data.losesOwnAccess || data.losesLastAdministrator) && (
        <p>
          恢复访问请联系{data.recovery === "installation_operator" ? "安装运维人员" : "平台管理员"}
          。
        </p>
      )}
    </>
  )
  return (
    <>
      {status}
      {details}
      {feedback}
      <div className="people-tools">
        <Button onClick={cancel}>取消删除</Button>
        <Button
          danger
          type="primary"
          disabled={!data}
          onClick={() =>
            data &&
            review({
              title: "永久删除身份源",
              details,
              check: async (signal) =>
                (await read(signal)).data?.confirmation === data.confirmation,
              send: async (signal, c) => {
                const result = await client.DELETE(source, {
                  params: {
                    path,
                    header: {
                      ...headers(workspace, c),
                      "MemberID-Confirm-Impact": data.confirmation,
                    },
                  },
                  body: {
                    expectedRevision: data.revision,
                    affectedMembers: data.affectedMembers,
                    losingLastSignIn: data.losingLastSignIn,
                  },
                  signal,
                })
                // A changed impact needs a fresh preview, even if the counts match.
                if (result.error?.status === 409)
                  return { error: { ...result.error, code: "conflict" } }
                return result
              },
              done: back,
              failed: reload,
            })
          }
        >
          确认永久删除
        </Button>
      </div>
    </>
  )
}

import { linkTo } from "../navigation.ts"
import { Configuration } from "./configuration.tsx"
import { Button, Input, Radio, Table, Tag, Typography } from "antd"
import { useState, type ReactNode } from "react"
import { enrollmentLink, Identifier, type Scope, useQuery, useReview, uuid } from "./tasks.tsx"
import type { Models, Query, Change } from "./transport.ts"
import { Groups, Selection } from "./selection.tsx"
import { Policies } from "./policies.tsx"
import { DirectoryButton } from "./directory.tsx"
import * as api from "./uses.ts"

type Use = Models["OIDCUse"]
type Item = Pick<Use, "ownerOrganizationId" | "ownerName" | "publisherDomain" | "enabled" | "displayName" | "use">
type Props<T extends Item> = Scope & {
  list: Query<{ items: T[] }>
  get: (id: string) => Query<T>
  change: (id: string, enabled: boolean) => Change<Models["ApplicationEnablement"]>
  identify: (app: T) => string
  protocol: string
  controls: (app: T, reload: () => void) => ReactNode
  enrollment?: (app: T, reload: () => void) => ReactNode
  warning: (app: T) => string
}

function state(app: Item) {
  return !app.enabled
    ? "全局停用"
    : app.use === "included" && ("policy" in app || "disclosure" in app)
      ? "所有方已接入"
      : { enabled: "已接入", included: "已包含", withdrawn: "已解除", available: "可以接入" }[app.use]
}

export function Consumers<T extends Item>(props: Props<T>) {
  const [id, select] = useState(() => {
    const link = enrollmentLink()
    return link?.protocol === props.protocol.toLowerCase() ? link.id : ""
  })
  const [q, set] = useState("")
  const { workspace, list, identify, protocol } = props
  const { data, status, reload } = useQuery(workspace, props.organizationId, list)
  const matches = data?.items.filter((app) =>
    [app.displayName, identify(app), app.ownerName, app.ownerOrganizationId].some((v) =>
      v.toLowerCase().includes(q.trim().toLowerCase())
    )
  )
  if (id)
    return (
      <>
        <Button
          onClick={() => {
            select("")
            if (enrollmentLink())
              history.replaceState(null, "", linkTo("uses", props.organizationId))
            reload()
          }}
        >
          返回接入列表
        </Button>
        <Consumer {...props} key={id} id={id} />
      </>
    )
  return (
    <>
      <div className="app-toolbar">
        <Typography.Text strong>本组织使用的 {protocol} 应用</Typography.Text>
        <Button onClick={reload}>刷新</Button>
      </div>
      <div className="app-toolbar">
        <Input
          allowClear
          value={q}
          onChange={(e) => set(e.target.value)}
          onPressEnter={() => uuid.test(q.trim()) && select(q.trim())}
          style={{ width: "min(25rem,100%)" }}
          aria-label="搜索应用或输入完整应用 ID"
          placeholder="搜索应用或输入完整应用 ID"
        />
        <Button type="primary" disabled={!uuid.test(q.trim())} onClick={() => select(q.trim())}>
          按 ID 查看接入
        </Button>
      </div>
      {status}
      {matches && (
        <Table<T>
          rowKey={identify}
          size="middle"
          pagination={{ hideOnSinglePage: true }}
          dataSource={matches}
          scroll={{ x: 600 }}
          locale={{ emptyText: "未找到匹配的已接入应用" }}
          columns={[
            {
              key: "name",
              title: "应用名称",
              render: (_, app) => (
                <Typography.Link onClick={() => select(identify(app))}>
                  {app.displayName}
                </Typography.Link>
              ),
            },
            { key: "owner", title: "发布组织", dataIndex: "ownerName" },
            { key: "publisher", title: "已验证的发布者域名", dataIndex: "publisherDomain" },
            {
              key: "id",
              title: "应用 ID",
              render: (_, app) => (
                <Typography.Text copyable={{ text: identify(app) }} title={identify(app)}>
                  {identify(app).slice(0, 8)}…{identify(app).slice(-4)}
                </Typography.Text>
              ),
            },
            { key: "status", title: "状态", render: (_, app) => <Tag>{state(app)}</Tag> },
            {
              key: "action",
              title: "操作",
              render: (_, app) => (
                <Button
                  size="small"
                  type="link"
                  aria-label={"接入详情 " + app.displayName}
                  onClick={() => select(identify(app))}
                >
                  接入详情
                </Button>
              ),
            },
          ]}
        />
      )}
    </>
  )
}

function Consumer<T extends Item>({
  workspace,
  id,
  get,
  organizationId,
  change,
  controls,
  enrollment,
  warning,
}: Props<T> & { id: string }) {
  const load = get(id)
  const { data: app, status, reload } = useQuery(workspace, id, load)
  const { review, feedback } = useReview(workspace)
  if (!app) return status
  const leave = app.use === "enabled"
  const title = leave ? "解除接入" : "接入应用"
  const details = (
    <>
      <Identifier name={app.displayName} id={id} />
      <Identifier name={"发布组织 · " + app.ownerName} id={app.ownerOrganizationId} />
      {app.publisherDomain && <span>已验证的发布者域名 · {app.publisherDomain}</span>}
      <Identifier name="接入组织" id={organizationId} />
    </>
  )
  return (
    <>
      <div className="app-fields">
        <div className="app-grid">{details}</div>
        <div className="app-actions">
          <Tag>{state(app)}</Tag>
          <Button onClick={reload}>重新查询</Button>
          {(leave || (!enrollment && app.enabled && app.use !== "included")) && (
            <Button
              type={leave ? "default" : "primary"}
              danger={leave}
              onClick={() =>
                review(
                  title,
                  <div className="app-preview">
                    {details}
                    <p className="app-danger">{warning(app)}</p>
                  </div>,
                  change(id, !leave),
                  load,
                  (current) => JSON.stringify(app) === JSON.stringify(current),
                  reload
                )
              }
            >
              {title}
            </Button>
          )}
        </div>
      </div>
      {feedback}
      {app.enabled && !leave && app.use !== "included" && enrollment?.(app, reload)}
      {(app.use === "enabled" || app.use === "included") && controls(app, reload)}
    </>
  )
}

export function LoginPolicy(props: Scope) {
  const { organizationId: org, workspace } = props
  const { review, feedback } = useReview(workspace)
  const load = api.getOIDCSignInDefault(org)
  const { data, status, reload } = useQuery(workspace, org, load)
  const allow = data?.allowEnrolledExternal
  if (!data) return status
  return (
    <section className="app-panel">
      <h2>登录策略</h2>
      <div className="app-actions">
        <span>外部应用默认登录 · {allow ? "允许" : "阻止"}</span>
        <Button
          onClick={() =>
            review(
              "更改外部应用默认登录",
              <>
                <Identifier name="当前组织" id={org} />
                <p className="app-danger">
                  {allow
                    ? "所有继承默认策略的外部应用将阻止登录，已有授权可能失效。"
                    : "所有继承默认策略的外部应用将允许符合条件的成员登录。"}
                </p>
              </>,
              api.setOIDCSignInDefault(org, { allowEnrolledExternal: !allow }),
              load,
              (current) => current.allowEnrolledExternal === allow,
              reload
            )
          }
        >
          {allow ? "改为默认阻止" : "改为默认允许"}
        </Button>
      </div>
      {feedback}
    </section>
  )
}

export function OIDCUses(props: Scope) {
  const { organizationId: org, workspace } = props
  const { data, status } = useQuery(workspace, org, api.getOIDCSignInDefault(org))
  if (!data) return status
  const allow = data.allowEnrolledExternal
  return (
    <Consumers
      {...props}
      protocol="OIDC"
      list={api.listOIDCUses(org)}
      get={(id) => api.getOIDCUse(org, id)}
      identify={(app) => app.clientId}
      change={(id, enabled) => api.setOIDCEnrollment(org, id, { enabled })}
      warning={(app) =>
        app.use === "enabled"
          ? "成员将无法登录或续期。目录读取和依赖此接入的授权将被撤销，重新接入不会恢复原授权和成员范围。"
          : "应用发布方可以更改登录回调地址，后续登录结果将发送到新地址，无需本组织重新审批。" + (allow
            ? "继承默认允许，所有符合条件的成员可以登录。"
            : "继承默认阻止，成员暂时无法登录。")
      }
      controls={(app, refresh) =>
        app.policy ? (
          <>
            {app.memberAdmission && <Configuration {...props} id={app.clientId} />}
            <SignIn {...props} app={app} reload={refresh} />
            {app.memberAdmission && <EmailSharing key={org + app.clientId} {...props} app={app} />}
            <div className="app-actions">
              <DirectoryButton {...props} clientId={app.clientId} refresh={refresh} />
            </div>
            <Policies
              {...props}
              id={app.clientId}
              owner={app.ownerOrganizationId === org}
              admission={!!app.memberAdmission}
              getAuth={api.getOIDCAuthenticationPolicy(org, app.clientId)}
              putAuth={(body) => api.setOIDCAuthenticationPolicy(org, app.clientId, body)}
              getAdmission={api.getOIDCAdmission(org, app.clientId)}
              putAdmission={(body) => api.putOIDCAdmission(org, app.clientId, body)}
              evaluate={(member) => api.evaluateOIDCAdmission(org, app.clientId, member)}
              reload={refresh}
            />
            <Visibility {...props} id={app.clientId} />
          </>
        ) : (
          <Tag>系统管理</Tag>
        )
      }
    />
  )
}

function SignIn({
  workspace,
  organizationId,
  app,
  reload,
}: Scope & { app: Use; reload: () => void }) {
  const load = api.getOIDCSignInPolicy(organizationId, app.clientId)
  const { data, status } = useQuery(workspace, app.clientId, load)
  const [choice, choose] = useState(app.policy!)
  const { review, feedback } = useReview(workspace)
  const own = app.use === "included"
  const label = { allow: "允许", block: "阻止", inherit: own ? "自有应用默认" : "组织默认" }
  return (
    <div className="app-fields">
      {status}
      {data && (
        <div className="app-actions">
          <strong>登录策略 · 当前{data.signInAllowed ? "允许" : "阻止"}</strong>
          <Radio.Group
            value={choice}
            onChange={(e) => choose(e.target.value)}
            options={(["inherit", "allow", "block"] as const)
              .filter((v) => !own || v !== "allow")
              .map((value) => ({ value, label: label[value] }))}
          />
          <Button
            disabled={choice === data.policy}
            onClick={() =>
              review(
                "更改登录策略",
                <>
                  <Identifier name={app.displayName} id={app.clientId} />
                  <p>登录策略 · {label[choice]}</p>
                  <p className="app-danger">
                    阻止登录将撤销依赖登录的授权。目录读取权限需要单独核对。
                  </p>
                </>,
                api.setOIDCSignInPolicy(organizationId, app.clientId, { policy: choice }),
                load,
                (next) => JSON.stringify(next) === JSON.stringify(data),
                reload
              )
            }
          >
            核对登录策略
          </Button>
        </div>
      )}
      {feedback}
    </div>
  )
}

function EmailSharing({ workspace, organizationId, app }: Scope & { app: Use }) {
  const load = api.getOIDCEmailSharing(organizationId, app.clientId)
  const { data, status, reload } = useQuery(workspace, app.clientId, load)
  const [choice, choose] = useState<Models["OIDCEmailSharing"]["policy"]>()
  const { review, feedback } = useReview(workspace)
  const labels = { disabled: "禁止共享", member: "由成员授权", organization: "由组织预授权" }
  return (
    <div className="app-fields">
      {status}
      {data && (
        <div className="app-actions">
          <strong>邮箱共享</strong>
          <Radio.Group
            aria-label="邮箱共享"
            value={choice ?? data.policy}
            onChange={(event) => choose(event.target.value)}
            options={Object.entries(labels).map(([value, label]) => ({ value, label }))}
          />
          <Button
            disabled={!choice || choice === data.policy}
            onClick={() =>
              choice && review(
                "更改邮箱共享",
                <>
                  <Identifier name={app.displayName} id={app.clientId} />
                  <p>邮箱共享 · {labels[data.policy]} → {labels[choice]}</p>
                  {choice === "organization" && (
                    <p className="app-danger">应用可在登录时获取成员的受管邮箱，无需成员逐一同意。</p>
                  )}
                  {choice === "disabled" && (
                    <p className="app-danger">将撤销邮箱共享授权。依赖邮箱的应用可能无法继续登录。</p>
                  )}
                </>,
                api.setOIDCEmailSharing(organizationId, app.clientId, { policy: choice }),
                load,
                (next) => next.policy === data.policy,
                () => {
                  choose(undefined)
                  reload()
                }
              )
            }
          >
            核对邮箱共享
          </Button>
        </div>
      )}
      {feedback}
    </div>
  )
}

function Visibility(props: Scope & { id: string }) {
  const load = api.getGroupVisibility(props.organizationId, props.id)
  const { data, status, reload } = useQuery(props.workspace, props.id, load)
  return (
    <details className="app-disclosure">
      <summary>可见成员组</summary>
      {status}
      {data && <VisibleGroups {...props} data={data} reload={reload} />}
    </details>
  )
}
function VisibleGroups({
  workspace,
  organizationId,
  id,
  data,
  reload,
}: Scope & { id: string; data: Models["OIDCGroupVisibility"]; reload: () => void }) {
  const [groups, change] = useState(data.groups)
  const { review, feedback } = useReview(workspace)
  const { revision, activationId } = data
  return (
    <div className="app-fields">
      <span>
        成员组目录读取 ·{" "}
        {data.groupDirectoryRead ? "已授权" : data.groupDirectoryAvailable ? "未授权" : "不可用"}
      </span>
      <Groups
        workspace={workspace}
        organizationId={organizationId}
        value={groups}
        change={change}
      />
      <div>
        <Button
          onClick={() =>
            review(
              "更改可见成员组",
              <>
                <Selection items={groups} />
                <p className="app-danger">
                  {groups.length
                    ? "已获授权的应用可读取这些组的名称和 ID。"
                    : "应用将看不到任何成员组。"}
                </p>
              </>,
              api.putGroupVisibility(organizationId, id, {
                revision,
                activationId,
                groupIds: groups.map((g) => g.id),
              }),
              api.getGroupVisibility(organizationId, id),
              (next) => next.activationId === activationId && next.revision === revision,
              reload
            )
          }
        >
          核对可见范围
        </Button>
      </div>
      {feedback}
    </div>
  )
}

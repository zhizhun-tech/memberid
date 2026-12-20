import { Alert, Button, Checkbox, Flex, Form, Input, Tag, Typography } from "antd"
import { useState } from "react"
import {
  client,
  headers,
  organization,
  organizations,
  useRead,
  useReview,
  type People,
  type Scope,
} from "./people.tsx"

const adminWarnings: Record<string, string> = {
  one_platform_administrator: "仅有一名可用的平台管理员",
  shared_provider: "平台管理员依赖同一身份源",
  no_local_password: "没有平台管理员设置本地密码",
}
type SettingsProps = Scope & { changed: () => void; openAdmins: () => void }
export default function Organizations(props: SettingsProps) {
  const { workspace, organizationId } = props
  const data = useRead(workspace, organizationId, (signal) =>
    client.GET(organization, {
      params: { header: headers(workspace), path: { organizationId } },
      signal,
    })
  )
  return (
    <>
      {data.status}
      {data.data && (
        <Settings
          {...props}
          record={data.data}
          reload={() => {
            data.reload()
            props.changed()
          }}
        />
      )}
    </>
  )
}

function Settings({
  workspace,
  record,
  openAdmins,
  reload,
  organizationId,
}: SettingsProps & { record: People["OrganizationDetail"]; reload: () => void }) {
  const { actor } = workspace.session
  const system = actor.platform && actor.organizationId === organizationId
  const [name, setName] = useState(record.displayName)
  const [allow, setAllow] = useState(record.allowSelfServiceUsername)
  const [slug, setSlug] = useState(record.slug)
  const [receipt, showReceipt] = useState(false)
  const { review, feedback } = useReview(workspace)
  const path = { organizationId }
  async function check(signal: AbortSignal) {
    const { data } = await client.GET(organization, {
      params: { path, header: headers(workspace) },
      signal,
    })
    return (
      data?.id === organizationId &&
      data.updatedAt === record.updatedAt &&
      data.slug === record.slug
    )
  }
  function update(title: string, body: People["UpdateOrganization"]) {
    review({
      title,
      details: (
        <>
          <strong>{record.displayName}</strong>
          <p>{organizationId}</p>
          {body.displayName && <p>组织名称改为 {body.displayName}</p>}
          {body.allowSelfServiceUsername !== undefined && (
            <p>{body.allowSelfServiceUsername ? "允许" : "不允许"}成员首次自行设置登录名</p>
          )}
          {body.status === "disabled" && (
            <Alert type="warning" title="组织内成员将无法登录，已授予的访问可能失效。" />
          )}
        </>
      ),
      check,
      send: (signal, c) =>
        client.PATCH(organization, {
          params: { path, header: headers(workspace, c) },
          body,
          signal,
        }),
      done: reload,
    })
  }
  const enabled = record.status === "enabled"
  return (
    <div className="people-section">
      <div className="people-title">
        <h2>
          组织资料 <Tag color={enabled ? "green" : "red"}>{enabled ? "已启用" : "已停用"}</Tag>
        </h2>
        <div className="people-tools">
          <Button onClick={reload}>重新查询</Button>
          {actor.platform && !system && (
            <Button
              danger={enabled}
              onClick={() =>
                update(enabled ? "停用组织" : "启用组织", {
                  status: enabled ? "disabled" : "enabled",
                })
              }
            >
              {enabled ? "停用组织" : "启用组织"}
            </Button>
          )}
        </div>
      </div>
      <Flex align="center" wrap gap="small">
        <Typography.Text type="secondary" copyable={{ text: organizationId }}>
          组织 ID　{organizationId}
        </Typography.Text>
        {system && <Tag color="blue">系统组织</Tag>}
      </Flex>
      {record.administratorStatus &&
        (record.administratorStatus.available ? (
          <Flex align="center" gap="small" wrap>
            <p>可用管理员 {record.administratorStatus.available} 人</p>
            <Button onClick={openAdmins}>查看管理员</Button>
          </Flex>
        ) : (
          <Alert
            type="warning"
            showIcon
            title="暂无可用管理员"
            style={{ marginTop: 16 }}
            action={
              <Button type="primary" onClick={openAdmins}>
                配置管理员
              </Button>
            }
          />
        ))}
      {record.administratorStatus?.available && record.administratorStatus.warnings.length ? (
        <Alert
          type="warning"
          showIcon
          title="管理员访问存在风险"
          description={record.administratorStatus.warnings
            .map((key) => adminWarnings[key] ?? key)
            .join("，")}
        />
      ) : null}
      <div className="people-columns">
        <div className="people-form">
          <label className="people-label">
            组织名称
            <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
          </label>
          <Checkbox checked={allow} onChange={(e) => setAllow(e.target.checked)}>
            允许成员首次自行设置登录名
          </Checkbox>
          <div>
            <Button
              type="primary"
              disabled={
                !name.trim() ||
                (name.trim() === record.displayName && allow === record.allowSelfServiceUsername)
              }
              onClick={() =>
                update("保存组织资料", {
                  ...(name.trim() !== record.displayName && { displayName: name.trim() }),
                  ...(allow !== record.allowSelfServiceUsername && {
                    allowSelfServiceUsername: allow,
                  }),
                })
              }
            >
              保存资料
            </Button>
          </div>
        </div>
        <div className="people-form">
          {!system && (actor.platform || !record.slug) ? (
            <>
              <label className="people-label">
                组织登录名
                <Input value={slug} onChange={(e) => setSlug(e.target.value)} />
              </label>
              <div>
                <Button
                  disabled={!slug.trim() || slug.trim() === record.slug}
                  onClick={() =>
                    review({
                      title: "更新组织登录名",
                      check,
                      details: (
                        <>
                          <p>
                            {record.displayName} · {organizationId}
                          </p>
                          <p>
                            {record.slug || "未设置"} → {slug.trim()}
                          </p>
                          <Alert
                            type="warning"
                            title={
                              record.slug
                                ? "旧登录链接将失效，旧登录名可被其他组织立即使用。"
                                : "设置后仅平台管理员可以修改。"
                            }
                          />
                        </>
                      ),
                      send: (signal, c) =>
                        client.PUT(`${organization}/login-slug`, {
                          params: { path, header: headers(workspace, c) },
                          body: { expectedSlug: record.slug, slug: slug.trim() },
                          signal,
                        }),
                      done: reload,
                    })
                  }
                >
                  更新登录名
                </Button>
              </div>
            </>
          ) : (
            <span>组织登录名　{record.slug || "未设置"}</span>
          )}
          {actor.platform && (
            <div>
              <Button onClick={() => showReceipt(!receipt)}>
                {receipt ? "收起" : "查询"}开户回执
              </Button>
            </div>
          )}
        </div>
      </div>
      {feedback}
      {receipt && <EnrollmentReceipt workspace={workspace} organizationId={organizationId} />}
    </div>
  )
}

function EnrollmentReceipt({ workspace, organizationId }: Scope) {
  const { data, status } = useRead(workspace, organizationId, (signal) =>
    client.GET(`${organization}/enrollment`, {
      params: { path: { organizationId }, header: headers(workspace) },
      signal,
    })
  )
  return (
    <>
      {status}
      {data && (
        <dl>
          <dt>初始成员</dt>
          <dd>{data.memberId}</dd>
          <dt>绑定 ID</dt>
          <dd>{data.bindingId}</dd>
          <dt>手机号认证因素 ID</dt>
          <dd>{data.authenticationFactorId}</dd>
          <dt>开户时间</dt>
          <dd>{new Date(data.createdAt).toLocaleString()}</dd>
        </dl>
      )}
    </>
  )
}

export function NewOrganization({
  workspace,
  select,
  organizationId,
}: Scope & { select: (id: string) => void }) {
  const [name, setName] = useState("")
  const [factor, setFactor] = useState("")
  const [enroll, setEnroll] = useState(false)
  const [key, setKey] = useState<string>(() => crypto.randomUUID())
  const [saved, save] = useState(false)
  const { review, feedback } = useReview(workspace)
  const displayName = name.trim()
  const title = enroll ? "开户并绑定初始成员" : "新建组织"
  const check = async (signal: AbortSignal) => {
    const { data } = await client.GET(organization, {
      params: { path: { organizationId }, header: headers(workspace) },
      signal,
    })
    return data?.id === organizationId
  }
  function create() {
    if (!displayName || (enroll && (!factor.trim() || !key || !saved))) return
    if (!enroll)
      review({
        title,
        details: <strong>{displayName}</strong>,
        check,
        send: (signal, c) =>
          client.POST(organizations, {
            params: { header: headers(workspace, c) },
            body: { displayName },
            signal,
          }),
        done: (data) => {
          setName("")
          select(data.id)
        },
      })
    else
      review({
        title,
        details: (
          <>
            <strong>{displayName}</strong>
            <p>绑定认证因素 {factor.trim()}</p>
            <p>开户请求 ID {key}</p>
          </>
        ),
        check,
        send: (signal, c) =>
          client.POST("/bff/v1/organization-enrollments", {
            params: { header: headers(workspace, c) },
            body: { displayName, idempotencyKey: key, authenticationFactorId: factor.trim() },
            signal,
          }),
        done: (data) => {
          setName("")
          setKey(crypto.randomUUID())
          setFactor("")
          save(false)
          select(data.organizationId)
        },
      })
  }
  return (
    <div className="people-section">
      <Form layout="vertical" onFinish={create}>
        <Form.Item label="组织名称" required htmlFor="create-organization">
          <Input
            id="create-organization"
            autoFocus
            maxLength={128}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Form.Item>
        <Checkbox checked={enroll} onChange={(e) => setEnroll(e.target.checked)}>
          同时绑定已验证手机号的初始成员
        </Checkbox>
        {enroll && (
          <>
            <label className="people-label">
              已验证的手机号认证因素 ID
              <Input value={factor} onChange={(e) => setFactor(e.target.value)} />
            </label>
            <label className="people-label">
              开户请求 ID
              <Input
                value={key}
                onChange={(e) => {
                  setKey(e.target.value.trim())
                  save(false)
                }}
              />
            </label>
            <Checkbox checked={saved} onChange={(e) => save(e.target.checked)}>
              已保存请求 ID，重试时使用同一 ID 和原始资料
            </Checkbox>
          </>
        )}
        <div style={{ marginTop: 16, textAlign: "end" }}>
          <Button
            type="primary"
            disabled={!displayName || (enroll && (!factor.trim() || !key || !saved))}
            htmlType="submit"
          >
            {title}
          </Button>
        </div>
      </Form>
      {feedback}
    </div>
  )
}

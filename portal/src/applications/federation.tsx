import { Alert, Button, Checkbox, Input, Modal, Radio, Table, Tag } from "antd"
import { useState } from "react"
import { useCursor } from "../people.tsx"
import { Configuration } from "./configuration.tsx"
import type { Models } from "./transport.ts"
import {
  Identifier,
  EnrollmentAddress,
  type Scope,
  lines,
  useQuery,
  useReview,
  uuid,
} from "./tasks.tsx"
import { ChooseMember, type Entry } from "./selection.tsx"
import { Consumers } from "./consumers.tsx"
import { PublisherDomain } from "./domains.tsx"
import { Policies } from "./policies.tsx"
import {
  eligibleRules,
  enrollmentChange,
  publicCertificates,
  validTemplate,
} from "./saml-values.ts"
import * as api from "./saml.ts"
import {
  SharedOutputs,
  LocalMappings,
  MappingSummary,
  useMappingFields,
  completeMappings,
  type OutputRow,
} from "./saml-mappings.tsx"

type Provider = Models["SAMLProvider"]
type Registration = Models["SAMLCreate"]
type Use = Models["SAMLUse"]
const fields = ["DisplayName", "Email", "OrganizationID"] as const
type Field = (typeof fields)[number]
const labels = { DisplayName: "显示名称", Email: "管理邮箱", OrganizationID: "组织 ID", Username: "用户名" }
const outputs = [...fields, "Username"] as const
const defaults = { DisplayName: "name", Email: "email", OrganizationID: "org_id", Username: "username" }

function AttributeSelection({ value, change }: { value: Field[]; change: (v: Field[]) => void }) {
  return (
    <fieldset>
      <legend>本组织向应用提供的属性</legend>
      <Checkbox.Group<Field>
        value={value}
        options={fields.map((key) => ({ value: key, label: labels[key] }))}
        onChange={change}
      />
    </fieldset>
  )
}

function attributeSummary(value: Field[]) {
  return value.map((field) => labels[field]).join("、") || "无"
}
const modes = { ownerOnly: "仅本组织", selected: "指定组织", open: "所有组织" }
const certStatus = {
  valid: "有效",
  expired: "已过期",
  expiring: "即将过期",
  notYetValid: "尚未生效",
}

function Metadata({ workspace, organizationId }: Scope) {
  const { data, status, reload } = useQuery(
    workspace,
    organizationId,
    api.getSAMLIdentityProvider(organizationId)
  )
  const certificate = data?.certificate
  return (
    <details className="app-disclosure">
      <summary>身份提供方元数据及签名证书</summary>
      {status}
      {data && (
        <div className="app-fields">
          <Identifier name="实体 ID" id={data.entityId} />
          <Identifier name="元数据" id={data.metadataUrl} />
          <Identifier name="单点登录" id={data.ssoUrl} />
          {certificate ? (
            <>
              <span>
                {certStatus[certificate.status]} ·{" "}
                {new Date(certificate.notBefore).toLocaleString()} –{" "}
                {new Date(certificate.notAfter).toLocaleString()}
              </span>
              <Identifier name="SHA-256" id={certificate.sha256} />
              <Input.TextArea
                aria-label="身份提供方签名证书"
                readOnly
                rows={7}
                value={certificate.pem}
              />
            </>
          ) : (
            <Alert type="warning" title="暂时无法确认签名证书" />
          )}
          <div>
            <Button onClick={reload}>重新检查</Button>
          </div>
        </div>
      )}
    </details>
  )
}

export function Federation(props: Scope) {
  const { workspace, organizationId } = props
  const cursor = useCursor()
  const [target, select] = useState<string>()
  const list = api.listSAMLServiceProviders(organizationId, cursor.after)
  const result = useQuery(workspace, organizationId + (cursor.after ?? ""), list)
  const { review, feedback } = useReview(workspace)
  function done() {
    select(undefined)
    cursor.reset()
    result.reload()
  }
  return (
    <>
      <Metadata {...props} />
      <div className="app-toolbar">
        <h2>服务提供方</h2>
        <div className="app-actions">
          <Button onClick={result.reload}>刷新</Button>
          <Button type="primary" onClick={() => select("add")}>
            注册服务提供方
          </Button>
        </div>
      </div>
      {result.status}
      {feedback}
      {result.data && (
        <>
          <Table
            rowKey="id"
            size="middle"
            pagination={false}
            scroll={{ x: 620 }}
            dataSource={result.data.items}
            locale={{ emptyText: "未找到服务提供方" }}
            columns={[
              {
                key: "name",
                title: "服务提供方",
                render: (_, item) => (
                  <Identifier name={item.displayName || item.entityId} id={item.id} />
                ),
              },
              { key: "entity", title: "实体 ID", dataIndex: "entityId" },
              {
                key: "status",
                title: "状态",
                render: (_, item) => (
                  <Tag>{item.retired ? "已退役" : item.enabled ? "已启用" : "已停用"}</Tag>
                ),
              },
              {
                key: "action",
                title: "操作",
                render: (_, item) => (
                  <Button
                    type="link"
                    size="small"
                    aria-label={"查看 " + item.entityId}
                    onClick={() => select(item.id)}
                  >
                    查看详情
                  </Button>
                ),
              },
            ]}
          />
          {cursor.controls(result.data.nextAfter)}
        </>
      )}
      {target && (
        <Modal
          open
          footer={null}
          width={720}
          title={target === "add" ? "注册服务提供方" : "服务提供方详情"}
          onCancel={() => select(undefined)}
        >
          {target === "add" ? (
            <RegistrationForm
              organizationId={organizationId}
              save={(body, details) =>
                review(
                  "注册服务提供方",
                  details,
                  api.createSAMLServiceProvider(organizationId, body),
                  list,
                  () => true,
                  done
                )
              }
            />
          ) : (
            <ServiceProvider {...props} id={target} done={done} />
          )}
        </Modal>
      )}
    </>
  )
}

function ServiceProvider({
  workspace,
  organizationId,
  id,
  done,
}: Scope & { id: string; done: () => void }) {
  const load = api.getSAMLServiceProvider(organizationId, id)
  const { data: item, status, reload } = useQuery(workspace, id, load)
  const { review, feedback } = useReview(workspace)
  if (!item) return status
  const { revision } = item
  const same = (other: Provider) => other.revision === revision && !other.retired
  return (
    <>
      <div className="app-fields">
        <Identifier name={item.displayName || item.entityId} id={id} />
        {!item.retired && <Configuration workspace={workspace} organizationId={organizationId} id={id} />}
        {!item.retired && (
          <PublisherDomain key={id} workspace={workspace} organizationId={organizationId} applicationId={id} protocol="saml" />
        )}
        {!item.retired && item.enrollmentMode !== "ownerOnly" && (
          <EnrollmentAddress protocol="saml" id={id} />
        )}
        <div className="app-actions">
          <Tag>修订 {revision}</Tag>
          <Button onClick={reload}>重新查询</Button>
          {!item.retired && (
            <Button
              danger
              onClick={() =>
                review(
                  "永久退役",
                  <>
                    <Identifier name={item.entityId} id={id} />
                    <p className="app-danger">
                      此操作不可撤销。所有组织都将停止登录，实体 ID 和主体映射将永久保留。
                    </p>
                  </>,
                  api.retireSAMLServiceProvider(organizationId, id, { revision }),
                  load,
                  same,
                  done
                )
              }
            >
              永久退役
            </Button>
          )}
        </div>
      </div>
      {feedback}
      {item.retired ? (
        <Tag>已退役</Tag>
      ) : (
        <RegistrationForm
          organizationId={organizationId}
          current={item}
          save={(body, details) =>
            review(
              "更新服务提供方",
              details,
              api.replaceSAMLServiceProvider(organizationId, id, { ...body, id, revision }),
              load,
              same,
              done
            )
          }
        />
      )}
    </>
  )
}

function RegistrationForm({
  organizationId,
  current,
  save,
}: {
  organizationId: string
  current?: Provider
  save: (body: Registration, details: React.ReactNode) => void
}) {
  const [mode, setMode] = useState(current?.enrollmentMode ?? "ownerOnly")
  const [approval, setApproval] = useState(current?.approvedOrganizationIds?.join("\n") ?? "")
  const [rules, update] = useState(current?.usernameTemplates ?? {})
  const [required, requireName] = useState(!current?.allowMissingUsername)
  const [error, setError] = useState("")
  const ids = mode === "selected" ? lines(approval) : []
  const organizations = eligibleRules(current, organizationId, mode, ids)
  const warning = enrollmentChange(current, mode, ids)
  const [attributes, setAttributes] = useState<Field[]>([...fields])
  const [extra, setExtra] = useState<OutputRow[]>(() =>
    Object.entries(current?.additionalOutputs ?? {}).map(([key, name]) => ({
      key,
      name,
      existing: true,
    }))
  )
  function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const value = (key: string) => String(form.get(key) ?? "").trim()
    const signingCertificates = publicCertificates(value("certificates"))
    if (!signingCertificates)
      return setError("请只填写完整的 PEM 公共证书，最多 4 个。切勿填写私钥。")
    if (!form.has("unsigned") && !signingCertificates.length)
      return setError("签名请求至少需要一个公共证书")
    if (
      ids.includes(organizationId) ||
      !ids.every((id) => uuid.test(id)) ||
      ids.length !== new Set(ids).size
    )
      return setError("请填写互不重复的外部组织 ID")
    const usernameTemplates: Record<string, string> = {}
    for (const org of organizations) {
      const rule = rules[org.organizationId]
      if (!validTemplate(rule))
        return setError(
          "模板需要一个 {username}。前后可加最多 63 个英文字母、数字、点、下划线或连字符，前缀须以字母或数字开头。"
        )
      if (rule) usernameTemplates[org.organizationId] = rule
    }
    const outputNames: Record<string, string> = {}
    const names = new Set<string>()
    for (const key of outputs) {
      const name = value("output-" + key) || defaults[key]
      if (names.has(name)) return setError("输出属性名称不能重复")
      names.add(name)
      if (name !== defaults[key]) outputNames[key] = name
    }
    const additionalOutputs: Record<string, string> = {}
    for (const row of extra) {
      const key = row.key.trim(),
        name = row.name.trim()
      if (!/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/.test(key) || Object.hasOwn(additionalOutputs, key))
        return setError("属性标识须唯一，以字母开头，仅限字母、数字和下划线")
      if (!name || names.has(name)) return setError("请填写互不重复的输出名称")
      additionalOutputs[key] = name
      names.add(name)
    }
    const removed = Object.keys(current?.additionalOutputs ?? {}).filter(
      (key) => !Object.hasOwn(additionalOutputs, key)
    )
    const body: Registration = {
      additionalOutputs,
      outputNames,
      entityId: current?.entityId ?? value("entityId"),
      displayName: value("displayName"),
      acsUrl: value("acsUrl"),
      enabled: form.has("enabled"),
      nameIdFormat: current?.nameIdFormat ?? "persistent",
      allowUnsignedRequests: form.has("unsigned"),
      preauthorized: form.has("preauthorized"),
      signingCertificates,
      enrollmentMode: mode,
      approvedOrganizationIds: ids,
      ...(current ? {} : { attributes }),
      allowMissingUsername: !required,
      usernameTemplates,
    }
    setError("")
    save(
      body,
      <div className="app-preview">
        <Identifier name={body.displayName || body.entityId} id={current?.id ?? organizationId} />
        <Identifier name="实体 ID" id={body.entityId} />
        <Identifier name="ACS" id={body.acsUrl} />
        <span>
          {modes[mode]} · {body.enabled ? "启用" : "停用"}
        </span>
        {ids.map((id) => (
          <code key={id}>{id}</code>
        ))}
        <span>签名证书 · {signingCertificates.length} 个</span>
        {!current && <span>本组织提供的属性 · {attributeSummary(attributes)}</span>}
        {outputs.map((key) => (
          <span key={key}>{labels[key]} → <code>{outputNames[key] ?? defaults[key]}</code></span>
        ))}
        {Object.entries(additionalOutputs).map(([key, name]) => (
          <span key={"extra-" + key}>
            {key} → <code>{name}</code>
          </span>
        ))}
        {removed.length > 0 && (
          <Alert
            type="warning"
            title={"将移除以下属性和所有组织对应的映射 · " + removed.join("、")}
          />
        )}
        <span>用户名 · {required ? "必需" : "可选"}</span>
        {Object.entries(usernameTemplates).map(([id, rule]) => (
          <code key={id}>
            {id} · {rule}
          </code>
        ))}
        {required && organizations.some((org) => !usernameTemplates[org.organizationId]) && (
          <strong className="app-danger">未配置用户名映射的组织将无法登录。</strong>
        )}
        {warning && <strong className="app-danger">{warning}</strong>}
        {!body.enabled && <strong className="app-danger">停用会阻止所有组织的新登录。</strong>}
        {body.allowUnsignedRequests && <strong className="app-danger">允许未签名请求。</strong>}
        {body.preauthorized && <strong className="app-danger">跳过成员确认。</strong>}
      </div>
    )
  }
  return (
    <form className="app-fields" onSubmit={submit}>
      <label>
        应用名称
        <Input name="displayName" maxLength={128} defaultValue={current?.displayName} />
      </label>
      <label>
        实体 ID
        <Input name="entityId" required readOnly={!!current} defaultValue={current?.entityId} />
      </label>
      <label>
        断言接收地址（ACS）
        <Input type="url" required name="acsUrl" defaultValue={current?.acsUrl} />
      </label>
      <div className="app-actions">
        <Checkbox name="enabled" defaultChecked={current?.enabled ?? true}>
          启用
        </Checkbox>
        <Checkbox name="preauthorized" defaultChecked={current?.preauthorized}>
          跳过成员确认
        </Checkbox>
      </div>
      <fieldset>
        <legend>请求签名</legend>
        <label>
          SP 公共证书（PEM）
          <Input.TextArea
            name="certificates"
            rows={4}
            defaultValue={current?.signingCertificates?.join("\n\n")}
          />
        </label>
        <Checkbox name="unsigned" defaultChecked={current?.allowUnsignedRequests}>
          允许未签名请求
        </Checkbox>
      </fieldset>
      <fieldset>
        <legend>允许接入</legend>
        <Radio.Group
          value={mode}
          onChange={(e) => setMode(e.target.value)}
          options={Object.entries(modes).map(([value, label]) => ({ value, label }))}
        />
        {mode === "selected" && (
          <label>
            组织 ID（每行一个）
            <Input.TextArea value={approval} onChange={(e) => setApproval(e.target.value)} />
          </label>
        )}
        {warning && <Alert type="warning" title={warning} />}
      </fieldset>
      {!current && <AttributeSelection value={attributes} change={setAttributes} />}
      <fieldset>
        <legend>所有接入组织共用的输出属性名称</legend>
        {outputs.map((key) => (
          <label key={key}>
            {labels[key]}
            <Input
              allowClear
              name={"output-" + key}
              placeholder={defaults[key]}
              defaultValue={current?.outputNames?.[key]}
            />
          </label>
        ))}
      </fieldset>
      <SharedOutputs rows={extra} change={setExtra} />
      <fieldset>
        <legend>身份标识和用户名</legend>
        <span>NameID · {current?.nameIdFormat ?? "persistent"}</span>
        <Checkbox checked={required} onChange={(e) => requireName(e.target.checked)}>
          登录时必须提供有效用户名
        </Checkbox>
        {organizations.map((org) => (
          <label key={org.organizationId}>
            <Identifier name={org.displayName} id={org.organizationId} />
            <Input
              placeholder="{username}"
              aria-label={"用户名模板 " + org.displayName}
              value={rules[org.organizationId] ?? ""}
              onChange={(e) => update({ ...rules, [org.organizationId]: e.target.value })}
            />
          </label>
        ))}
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

function LocalDisclosure({
  app,
  reload,
  workspace,
  organizationId,
}: Scope & { app: Use; reload: () => void }) {
  const current = app.disclosure
  const [value, change] = useState<Field[]>(current?.attributes ?? [...fields])
  const names = app.additionalOutputs ?? {}
  const [mappings, setMappings] = useState<Models["SAMLMapping"][]>(current?.mappings ?? [])
  const { custom, status } = useMappingFields({ workspace, organizationId }, names)
  const { review, feedback } = useReview(workspace)
  const title = current ? "保存属性设置" : "接入应用"
  const id = app.applicationId
  return (
    <div className="app-fields">
      <AttributeSelection value={value} change={change} />
      {Object.keys(names).length > 0 && (
        <>
          {status}
          <LocalMappings
            names={names}
            attributes={value}
            rules={mappings}
            change={setMappings}
            custom={custom}
          />
        </>
      )}
      <div>
        <Button
          type="primary"
          disabled={!completeMappings(mappings)}
          onClick={() =>
            review(
              title,
              <div className="app-preview">
                <Identifier name={app.displayName} id={id} />
                <Identifier name="接入组织" id={organizationId} />
                <Identifier name={app.ownerName} id={app.ownerOrganizationId} />
                {current && <span>原属性 · {attributeSummary(current.attributes)}</span>}
                <span>本组织提供的属性 · {attributeSummary(value)}</span>
                <MappingSummary rules={mappings} names={names} labels={custom} />
                {current?.mappings
                  ?.filter((old) => !mappings.some((m) => m.output === old.output))
                  .map((m) => (
                    <span key={m.output}>停止提供 · {names[m.output]}</span>
                  ))}
              </div>,
              api.setSAMLEnrollment(organizationId, id, {
                enabled: true,
                attributes: value,
                mappings,
                expectedRevision: current?.revision,
              }),
              api.getSAMLUse(organizationId, id),
              (fresh) => JSON.stringify(fresh) === JSON.stringify(app),
              reload
            )
          }
        >
          {title}
        </Button>
      </div>
      {feedback}
    </div>
  )
}

export function SAMLUses(props: Scope) {
  const { organizationId: org } = props
  return (
    <Consumers
      {...props}
      protocol="SAML"
      list={api.listSAMLUses(org)}
      get={(id) => api.getSAMLUse(org, id)}
      identify={(app) => app.applicationId}
      change={(id, enabled) => api.setSAMLEnrollment(org, id, { enabled })}
      enrollment={(app, reload) => <LocalDisclosure {...props} app={app} reload={reload} />}
      warning={(app) =>
        app.use === "enabled"
          ? "成员将无法发起新登录，用户名映射会被删除。应用内已有会话由应用管理。"
          : "启用后，符合条件的成员可通过该应用登录。"
      }
      controls={(app, refresh) => (
        <>
          <Configuration {...props} id={app.applicationId} />
          {app.disclosure && (
            <LocalDisclosure key={app.disclosure.revision} {...props} app={app} reload={refresh} />
          )}
          <Policies
            {...props}
            id={app.applicationId}
            owner={app.ownerOrganizationId === org}
            admission={!!app.memberAdmission}
            getAuth={api.getSAMLAuthenticationPolicy(org, app.applicationId)}
            putAuth={(body) => api.setSAMLAuthenticationPolicy(org, app.applicationId, body)}
            getAdmission={api.getSAMLAdmission(org, app.applicationId)}
            putAdmission={(body) => api.putSAMLAdmission(org, app.applicationId, body)}
            evaluate={(member) => api.evaluateSAMLAdmission(org, app.applicationId, member)}
            reload={refresh}
          />
          {app.enabled && app.use === "enabled" && <NameIDs {...props} app={app} />}
        </>
      )}
    />
  )
}

function NameIDs(props: Scope & { app: Use }) {
  const [member, choose] = useState<Entry>()
  return (
    <details className="app-disclosure">
      <summary>成员 NameID</summary>
      <div className="app-fields">
        <div>
          <ChooseMember {...props} choose={choose} />
        </div>
        {member && <NameID {...props} key={member.id} member={member} />}
      </div>
    </details>
  )
}

function NameID({ workspace, organizationId, app, member }: Scope & { app: Use; member: Entry }) {
  const load = api.inspectEnrolledSAMLNameID(organizationId, app.applicationId, member.id)
  const { data, status, reload } = useQuery(workspace, member.id, load)
  const { review, feedback } = useReview(workspace)
  return (
    <>
      <Identifier name={member.displayName} id={member.id} />
      {status}
      {data &&
        (data.value ? (
          <Identifier name={data.nameIdFormat} id={data.value} />
        ) : (
          <div>
            <Button
              onClick={() =>
                review(
                  "预分配 NameID",
                  <>
                    <Identifier name={app.displayName} id={app.applicationId} />
                    <Identifier name={data.displayName} id={member.id} />
                    <p>此映射将永久保留，解除接入不会释放。</p>
                  </>,
                  api.allocateEnrolledSAMLNameID(organizationId, app.applicationId, member.id, {}),
                  load,
                  (fresh) => !fresh.value && fresh.displayName === data.displayName,
                  reload
                )
              }
            >
              预分配 NameID
            </Button>
          </div>
        ))}
      {feedback}
    </>
  )
}

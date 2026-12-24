import { Alert, Button, Flex, Form, Input, InputNumber, Select, Table, Tag } from "antd"
import { Identifier, useQuery, useReview, uuid, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import * as api from "./service-api.ts"

type Policy = Models["ContinuingPolicy"]
type Proposal = Models["ContinuingPolicyInput"]
type Decision = Models["ContinuingDecision"]
type Limits = Pick<Proposal, "permissions" | "presentations" | "maxDays">
const presentations = { browser: "浏览器交互", backend: "后台无人值守" }
const paths = { host: "托管服务账号", application: "应用身份", account: "直属服务账号" }
const required = [{ required: true, message: "请填写此项" }]
const identifier = [...required, { pattern: uuid, message: "请输入有效的 ID" }]

function Summary({ item }: { item: Proposal }) {
  return <>
    <Identifier name={paths[item.use] + " · 签名客户端"} id={item.clientId} />
    {item.bindingId && <Identifier name="托管信任" id={item.bindingId} />}
    <Identifier name="目标 API" id={item.resourceId} />
    <div>{item.permissions.join("、")} · {item.presentations.map((x) => presentations[x]).join("、")}</div>
    <div>{item.maxDays ? "授权后最多 " + item.maxDays + " 天" : "不限制授权天数"}</div>
  </>
}

function LimitsFields({ policy }: { policy?: Policy }) {
  const uses = policy?.presentations ?? (["browser", "backend"] as const)
  return <>
    <Form.Item name="permissions" label="API 权限" rules={required}>
      <Select mode={policy ? "multiple" : "tags"} tokenSeparators={[" ", ","]}
        options={policy?.permissions.map((value) => ({ value, label: value }))} />
    </Form.Item>
    <Form.Item name="presentations" label="使用方式" rules={required}>
      <Select mode="multiple" options={uses.map((value) => ({ value, label: presentations[value] }))} />
    </Form.Item>
    <Form.Item name="maxDays" label={policy?.maxDays ? "最长授权天数" : "最长授权天数（0 表示不限制）"} rules={required}>
      <InputNumber precision={0} min={policy?.maxDays ? 1 : 0} max={policy?.maxDays || 36500} />
    </Form.Item>
  </>
}

function ProposalForm({ propose }: { propose: (item: Proposal, reset: () => void) => void }) {
  const [form] = Form.useForm<Proposal>()
  const path = Form.useWatch("use", form)
  return <Form form={form} layout="vertical" initialValues={{ maxDays: 0 }}
    onFinish={(item) => propose(item, () => form.resetFields())}>
    <Form.Item name="clientId" label="签名客户端 ID" rules={identifier}><Input /></Form.Item>
    <Form.Item name="use" label="执行身份" rules={required}>
      <Select options={Object.entries(paths).map(([value, label]) => ({ value, label }))} />
    </Form.Item>
    {path === "host" && <Form.Item name="bindingId" label="托管信任 ID" preserve={false} rules={identifier}><Input /></Form.Item>}
    <Form.Item name="resourceId" label="目标 API ID" rules={identifier}><Input /></Form.Item>
    <LimitsFields />
    <Button type="primary" htmlType="submit">提交策略</Button>
  </Form>
}

function Parties({ item }: { item: Policy }) {
  return <>
    <Identifier name={item.actorName + " · 执行身份"} id={item.actorId} />
    <Summary item={item} />
    {Array.from(new Set([item.organizationId, item.controllerId, item.ownerId])).map((org) => {
      const roles = [org === item.organizationId && "使用方", org === item.controllerId && "客户端控制方",
        org === item.ownerId && "API 所有方"].filter(Boolean)
      return <Identifier key={org} name={roles.join("、") + (item.approvedBy.includes(org) ? " · 已批准" : " · 待批准")} id={org} />
    })}
  </>
}

export function ContinuingPolicies({ workspace, organizationId: org }: Scope) {
  const load = api.continuingPolicies(org)
  const { data, status, reload } = useQuery(workspace, org, load)
  const { review, feedback } = useReview(workspace)
  function decide(item: Policy, operation: Decision["operation"], limits?: Limits) {
    const body: Decision = { operation, expectedRevision: item.revision }
    if (limits) {
      body.permissions = limits.permissions
      body.presentations = limits.presentations
      if (limits.maxDays) body.maxDays = limits.maxDays
    }
    const title = { approve: "批准持续委托策略", withdraw: "撤回持续委托策略", narrow: "缩小持续委托范围" }[operation]
    review(title, <>
      <Parties item={item} />
      {limits && <><strong>调整后</strong><Summary item={{ ...item, ...limits }} /></>}
      <Alert type="warning" showIcon title={operation === "approve"
        ? "各方批准且成员本人授权后，服务可在成员退出登录后继续代表其访问目标 API。"
        : "受影响的授权将立即停止签发，已发出的令牌可能在过期前仍被离线接受。"} />
    </>, api.decidePolicy(org, item.id, body), load,
    (current) => current.items.some((p) => p.id === item.id && p.revision === item.revision), reload, reload)
  }
  return <Flex vertical gap="middle">
    {status}
    {feedback}
    {data && <>
      <details><summary>新建持续委托策略</summary>
        <ProposalForm propose={(item, reset) => review("提交持续委托策略", <Summary item={item} />,
          api.proposePolicy(org, item), load, () => true, () => { reset(); reload() }, reload)} />
      </details>
      <Button onClick={reload}>刷新列表</Button>
      <Table<Policy> rowKey="id" dataSource={data.items} locale={{ emptyText: "暂无持续委托策略" }}
        scroll={{ x: 620 }} columns={[
          { title: "执行身份", render: (_, item) => <Identifier name={item.actorName || item.clientName} id={item.actorId} /> },
          { title: "目标 API", render: (_, item) => <Identifier name={item.resourceName} id={item.resourceUri} /> },
          { title: "状态", render: (_, item) => <Tag>{item.active ? "已生效" : "未生效"}</Tag> },
        ]} expandable={{ expandedRowRender: (item) => <Flex vertical gap="small">
          <Identifier name="策略 ID" id={item.id} />
          <Parties item={item} />
          <Flex gap="small">
            {!item.approvedBy.includes(org) && <Button type="primary" onClick={() => decide(item, "approve")}>批准</Button>}
            <Button danger onClick={() => decide(item, "withdraw")}>撤回策略</Button>
          </Flex>
          <details><summary>缩小授权范围</summary>
            <Form<Limits> key={item.revision} initialValues={item} onFinish={(values) => decide(item, "narrow", values)}>
              <LimitsFields policy={item} />
              <Button htmlType="submit">保存范围</Button>
            </Form>
          </details>
        </Flex> }} />
    </>}
  </Flex>
}

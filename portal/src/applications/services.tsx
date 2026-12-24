import { Alert, Button, Flex, Input, Modal, Table, Tabs, Tag } from "antd"
import { useState } from "react"
import { useCursor } from "../people.tsx"
import { Identifier, useQuery, useReview, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import * as api from "./service-api.ts"
import { statuses } from "./service-values.ts"
import { Enrollment, ServiceKeys } from "./service-keys.tsx"
import { Activity, ServiceAccess, ServiceGrants } from "./service-grants.tsx"
import { GrantBatches } from "./grant-batches.tsx"
import { ContinuingPolicies } from "./continuing-policies.tsx"

type Account = Models["ServiceAccount"]

function AccountDetails(props: Scope & { id: string; updated: () => void }) {
  const { workspace, organizationId: org, id, updated } = props
  const load = api.getAccount(org, id)
  const { data: item, status, reload } = useQuery(workspace, org + id, load)
  const activity = useQuery(workspace, org + id, api.getActivity(org, id))
  const { review, feedback } = useReview(workspace)
  const [tab, choose] = useState("impact")
  const [host, selectHost] = useState("")
  const [name, rename] = useState("")
  function refresh() {
    reload()
    activity.reload()
    updated()
  }
  function change(item: Account, title: string, value: Omit<Models["ServiceAccountChange"], "expectedRevision">) {
    const current = activity.data
    if (!current) return
    review(title,
      <>
        <Activity item={current} impact />
        {value.displayName && <p>新名称　{value.displayName}</p>}
        {value.clientAction && <Alert type="warning" title="仅变更直属客户端，受信任的托管应用不受影响。" />}
        {value.status && value.status !== "active" && <Alert type="warning" title="直属客户端和所有托管应用将失去此账号的访问和委托能力。" />}
        {(value.status === "retired" || value.clientAction === "retire") && <Alert type="error" title="退役不可恢复。" />}
      </>, api.updateAccount(org, item.id, { ...value, expectedRevision: item.revision, expectedImpact: current.review }),
      api.getActivity(org, id), (next) => next.review === current.review,
      () => { choose("impact"); rename(""); refresh() }, refresh)
  }
  if (!item) return status
  const direct = !!item.clientId && item.clientStatus !== "retired"
  const retired = item.status === "retired"
  const active = item.status === "active"
  const actions = !retired && activity.data && (
    <Flex gap="small" wrap>
      <Button onClick={() => change(item, active ? "暂停服务账号" : "恢复服务账号", { status: active ? "suspended" : "active" })}>{active ? "暂停账号" : "恢复账号"}</Button>
      <Button danger onClick={() => change(item, "退役服务账号", { status: "retired" })}>退役账号</Button>
    </Flex>
  )
  const client = (
    <div className="app-fields">
      {item.clientId && <Identifier name={"直属客户端 · " + statuses[item.clientStatus!]} id={item.clientId} />}
      {!retired && activity.data && <Flex gap="small" wrap>
        {!direct && active && <Button onClick={() => change(item, "注册直属客户端", { clientAction: "register" })}>注册直属客户端</Button>}
        {item.clientStatus === "active" && <Button onClick={() => change(item, "停用直属客户端", { clientAction: "disable" })}>停用直属客户端</Button>}
        {item.clientStatus === "disabled" && active && <Button onClick={() => change(item, "启用直属客户端", { clientAction: "enable" })}>启用直属客户端</Button>}
        {direct && <Button danger onClick={() => change(item, "退役直属客户端", { clientAction: "retire" })}>退役直属客户端</Button>}
      </Flex>}
      {direct && <ServiceKeys {...props} account changed={activity.reload} />}
    </div>
  )
  return (
    <>
      {feedback}
      <Flex gap="small" wrap align="center">
        <strong>{item.displayName}</strong><Tag>{statuses[item.status]}</Tag>
        <Button onClick={refresh}>刷新账号</Button>
      </Flex>
      {activity.status}
      <Tabs activeKey={tab} onChange={choose} destroyOnHidden items={[
        { key: "impact", label: "访问与记录", children: <>
          {activity.data && <Activity item={activity.data} onHost={retired ? undefined : (client) => { selectHost(client); choose("host") }} />}
          {actions}
          {!retired && <form className="app-fields" onSubmit={(e) => { e.preventDefault(); change(item, "修改服务账号名称", { displayName: name.trim() }) }}>
            <label>新名称<Input value={name} onChange={(e) => rename(e.target.value)} maxLength={128} /></label>
            <div><Button htmlType="submit" disabled={!activity.data || !name.trim() || name.trim() === item.displayName}>修改名称</Button></div>
          </form>}
        </> },
        ...(!retired ? [{ key: "host", label: "托管信任", children: <ServiceAccess {...props} account={item.id} initial={host} changed={activity.reload} /> }] : []),
        { key: "client", label: "直属客户端", children: client },
        ...(!direct && active ? [{ key: "enroll", label: "安装登记", children: <Enrollment {...props} account={item} activated={() => { choose("client"); refresh() }} /> }] : []),
      ]} />
    </>
  )
}

function Accounts(props: Scope) {
  const { workspace, organizationId: org } = props
  const [selected, select] = useState("")
  const [name, edit] = useState("")
  const [key, replace] = useState(() => crypto.randomUUID())
  const { review, feedback } = useReview(workspace)
  const page = useCursor()
  const load = api.listAccounts(org, page.after)
  const { data, status, reload } = useQuery(workspace, org + page.after, load)
  return (
    <>
      <form className="app-fields" onSubmit={(e) => {
        e.preventDefault()
        review("创建服务账号", <Identifier name={name.trim() + " · 所属组织"} id={org} />,
          api.createAccount(org, { displayName: name.trim(), creationKey: key }), load, () => true,
          (created) => { edit(""); replace(crypto.randomUUID()); select(created.id); page.reset(); reload() }, reload)
      }}>
        <label>服务账号名称<Input value={name} maxLength={128} onChange={(e) => edit(e.target.value)} /></label>
        <Flex wrap gap="small">
          <Button type="primary" htmlType="submit" disabled={!name.trim() || !data}>创建服务账号</Button>
          <Button onClick={reload}>刷新列表</Button>
        </Flex>
      </form>
      {feedback}
      {status}
      {data && <Table rowKey="id" dataSource={data.items} pagination={false}
        locale={{ emptyText: "暂无服务账号" }} scroll={{ x: 550 }}
        columns={[
          { title: "服务账号", key: "account", render: (_, a) => <Identifier name={a.displayName} id={a.id} /> },
          { title: "账号状态", key: "status", render: (_, a) => <Tag>{statuses[a.status]}</Tag> },
          { title: "直属客户端", key: "direct", render: (_, a) => a.clientStatus ? statuses[a.clientStatus] : "未注册" },
          { title: "操作", key: "inspect", render: (_, a) => <Button aria-label={"查看 " + a.displayName} onClick={() => select(a.id)}>查看详情</Button> },
        ]} />}
      {page.controls(data?.nextAfter)}
      {selected && <Modal open width={720} title="服务账号" footer={null} onCancel={() => select("")}>
        <AccountDetails {...props} id={selected} updated={reload} />
      </Modal>}
    </>
  )
}

export function Services(props: Scope) {
  return (
    <Tabs destroyOnHidden items={[
      { key: "accounts", label: "服务账号", children: <Accounts {...props} /> },
      { key: "access", label: "应用身份服务访问", children: <ServiceAccess {...props} /> },
      { key: "grants", label: "应用权限", children: <ServiceGrants {...props} /> },
      { key: "continuing", label: "持续委托", children: <ContinuingPolicies key={props.organizationId} {...props} /> },
      { key: "batches", label: "批量审批", children: <GrantBatches key={props.organizationId} {...props} /> },
      { key: "enroll", label: "安装登记", children: <Enrollment {...props} /> },
    ]} />
  )
}

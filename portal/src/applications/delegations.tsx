import { Button, Input, Select, Tag } from "antd"
import { useState } from "react"
import { type Scope, Identifier, lines, OneTimeSecret, useQuery, useReview, uuid } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import * as api from "./api.ts"
import { client, headers, organization } from "../people.tsx"

type Record = Models["APIDelegation"]
export function Delegations(props: Scope) {
  const { organizationId: org, workspace } = props
  const [id, change] = useState("")
  const [selected, select] = useState("")
  const [error, setError] = useState("")
  const [actor, chooseActor] = useState<Models["DelegationServiceActor"]["use"] | "dedicated">("dedicated")
  const { review, feedback } = useReview(workspace)
  if (selected)
    return (
      <>
        <Button onClick={() => select("")}>返回委托查询</Button>
        <Inspect {...props} id={selected} />
      </>
    )
  function propose(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const field = (name: string) => String(form.get(name)).trim()
    const body: Models["APIDelegationProposal"] = {
      clientId: field("clientId"),
      sourceId: field("sourceId"),
      targetId: field("targetId"),
      sourceScope: field("sourceScope"),
      targetScopes: lines(field("targetScopes")),
      serviceActor: actor === "dedicated" ? undefined : {
        clientId: field("actorClient"),
        use: actor,
        bindingId: actor === "host" ? field("binding") : undefined,
      },
    }
    if (body.serviceActor && (!uuid.test(body.serviceActor.clientId) ||
      (actor === "host" && !uuid.test(body.serviceActor.bindingId ?? ""))))
      return setError("请核对执行客户端和托管信任 ID")
    if (
      ![body.clientId, body.sourceId, body.targetId].every((v) => uuid.test(v)) ||
      body.sourceId === body.targetId
    )
      return setError("请核对应用 ID 和两个不同的 API ID")
    if (
      !body.sourceScope ||
      !body.targetScopes.length ||
      body.targetScopes.length !== new Set(body.targetScopes).size
    )
      return setError("请核对来源权限和不重复的目标权限")
    setError("")
    review(
      "提出委托",
      <div className="app-preview">
        <Identifier name="使用组织" id={org} />
        <Identifier name="应用" id={body.clientId} />
        <Identifier name={"来源 · " + body.sourceScope} id={body.sourceId} />
        <Identifier name={"目标 · " + body.targetScopes.join("、")} id={body.targetId} />
        {body.serviceActor && <Identifier name="执行客户端" id={body.serviceActor.clientId} />}
        {body.serviceActor?.bindingId && <Identifier name="托管信任" id={body.serviceActor.bindingId} />}
      </div>,
      api.createAPIDelegation(org, body),
      (_, signal) =>
        client.GET(organization, {
          params: { header: headers(workspace), path: { organizationId: org } },
          signal,
        }),
      (fresh) => fresh.id === org,
      (record) => {
        change(record.id)
        select(record.id)
      }
    )
  }
  return (
    <>
      <div className="app-toolbar">
        <Input
          style={{ width: "min(24rem,100%)" }}
          aria-label="委托 ID"
          placeholder="委托 ID"
          value={id}
          onChange={(e) => change(e.target.value.trim())}
        />
        <Button disabled={!uuid.test(id)} onClick={() => select(id)}>
          查询委托
        </Button>
      </div>
      <form onSubmit={propose} className="app-fields">
        <h2>为本组织提出委托</h2>
        <label>代表成员执行的身份
          <Select aria-label="代表成员执行的身份" value={actor} onChange={chooseActor}
            options={[
              { value: "dedicated", label: "专用委托客户端" },
              { value: "application", label: "应用身份" },
              { value: "host", label: "服务账号 · 托管应用" },
              { value: "account", label: "服务账号 · 直属客户端" },
            ]} />
        </label>
        {actor !== "dedicated" && <label>执行客户端 ID<Input required name="actorClient" /></label>}
        {actor === "host" && <label>托管信任 ID<Input required name="binding" /></label>}
        <label>
          发起应用 ID
          <Input required name="clientId" />
        </label>
        <div className="app-grid">
          <label>
            来源 API ID
            <Input required name="sourceId" />
          </label>
          <label>
            来源权限
            <Input required name="sourceScope" />
          </label>
        </div>
        <label>
          目标 API ID
          <Input required name="targetId" />
        </label>
        <label>
          目标权限（每行一个）
          <Input.TextArea required name="targetScopes" />
        </label>
        <div>
          <Button type="primary" htmlType="submit">
            核对委托
          </Button>
        </div>
        <div role="alert" className="app-danger">
          {error}
        </div>
      </form>
      {feedback}
    </>
  )
}

function Mapping({ item, org }: { item: Record; org: string }) {
  const roles = [
    ["使用方", item.organizationId],
    ["应用所有方", item.clientOwnerId],
    ["来源所有方", item.source.ownerOrganizationId],
    ["目标所有方", item.target.ownerOrganizationId],
  ]
  return (
    <div className="app-fields">
      <Identifier name={"委托 · 修订 " + item.revision} id={item.id} />
      <Identifier name={item.clientName} id={item.clientId} />
      {item.serviceActor && <>
        <Identifier name="执行客户端" id={item.serviceActor.clientId} />
        {item.actorSubjectId && <Identifier name={item.actorName + (item.actorKind === "serviceAccount" ? " · 服务账号" : " · 应用身份")} id={item.actorSubjectId} />}
        {item.serviceActor.bindingId && <Identifier name="托管信任" id={item.serviceActor.bindingId} />}
      </>}
      {[item.source, item.target].map((r, i) => (
        <div key={r.id}>
          <Identifier name={(i ? "目标 · " : "来源 · ") + r.displayName} id={r.id} />
          <code>{r.resourceUri}</code>
          {r.scopes.map((s) => (
            <p key={s.name}>
              {s.name} · {s.description}
            </p>
          ))}
        </div>
      ))}
      {roles.map(([role, id]) => (
        <div key={role}>
          <Tag>{item.approvedBy?.includes(id) ? "已同意" : "未同意"}</Tag>
          <Identifier name={role + (org === id ? " · 本组织" : "")} id={id} />
        </div>
      ))}
    </div>
  )
}

function Inspect({ id, organizationId: org, workspace }: Scope & { id: string }) {
  const load = api.getAPIDelegation(org, id)
  const { data: item, status, reload } = useQuery(workspace, id, load)
  const { review, feedback } = useReview(workspace)
  const [credential, show] = useState<{ id: string; secret: string }>()
  function act(item: Record, operation: "approve" | "withdraw") {
    review(
      operation === "approve" ? "同意本组织的所有角色" : "永久撤回委托",
      <>
        <Mapping item={item} org={org} />
        <p className="app-danger">
          {operation === "approve"
            ? "各方同意后，来源服务可按此映射申请代表成员的令牌。"
            : "此映射及其凭据将失效，之后需要重新提出并审批。"}
        </p>
      </>,
      api.replaceAPIDelegation(org, id, { operation, expectedRevision: item.revision }),
      load,
      (fresh) => fresh.revision === item.revision,
      (result) => {
        if (result.actorClientId && result.secret) show({ id: result.actorClientId, secret: result.secret })
        reload()
      }
    )
  }
  return (
    <>
      {status}
      {feedback}
      {item && (
        <>
          <Mapping item={item} org={org} />
          <div className="app-actions">
            <Tag>{item.withdrawn ? "已撤回" : item.active ? "已生效" : "未生效"}</Tag>
            <Button onClick={reload}>刷新</Button>
            {!item.withdrawn && !item.approvedBy?.includes(org) && (
              <Button type="primary" onClick={() => act(item, "approve")}>
                同意委托
              </Button>
            )}
            {!item.withdrawn && (
              <Button danger onClick={() => act(item, "withdraw")}>
                撤回委托
              </Button>
            )}
          </div>
        </>
      )}
      {credential && (
        <OneTimeSecret label="来源服务客户端 ID" {...credential} close={() => show(undefined)} />
      )}
    </>
  )
}

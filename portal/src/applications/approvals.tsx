import { Alert, Button, Checkbox, Input, Tag } from "antd"
import { useState } from "react"
import { type Scope, Identifier, useQuery, useReview, uuid } from "./tasks.tsx"
import type { Models } from "./transport.ts"
import { ChooseMember, Selection, type Entry, Groups } from "./selection.tsx"
import { changes, consentLabels, editScopes, updateLists, selectionChanges } from "./decisions.ts"
import * as api from "./api.ts"

type Decision = Models["APIDecision"]
type Review = Models["APIAccessReview"]
type Rule = Models["APIScopeSelection"]
const titles = {
  resource: "API 所有方 · 允许应用申请",
  client: "应用所有方 · 申请权限",
  consumer: "使用方 · 允许成员授权",
}

export function Approvals(props: Scope) {
  const [client, setClient] = useState("")
  const [resource, setResource] = useState("")
  const [pair, check] = useState<{ clientId: string; resourceId: string }>()
  if (pair)
    return (
      <>
        <Button onClick={() => check(undefined)}>返回查询</Button>
        <Inspect {...props} {...pair} />
      </>
    )
  return (
    <form
      className="app-fields"
      onSubmit={(e) => {
        e.preventDefault()
        if (uuid.test(client) && uuid.test(resource)) check({ clientId: client, resourceId: resource })
      }}
    >
      <h2>查询应用与 API 的授权</h2>
      <label>
        应用 ID
        <Input name="clientId" value={client} onChange={(e) => setClient(e.target.value.trim())} />
      </label>
      <label>
        API 资源 ID
        <Input name="resourceId" value={resource} onChange={(e) => setResource(e.target.value.trim())} />
      </label>
      <div>
        <Button type="primary" htmlType="submit" disabled={!uuid.test(client) || !uuid.test(resource)}>
          查看授权
        </Button>
      </div>
    </form>
  )
}

function Inspect(props: Scope & { clientId: string; resourceId: string }) {
  const { clientId, resourceId, workspace, organizationId } = props
  const { data, status, reload } = useQuery(
    workspace,
    organizationId + clientId + resourceId,
    api.getAPIAccess(organizationId, clientId, resourceId)
  )
  return (
    <>
      {status}
      {data && <Editor key={data.review} {...props} current={data} reload={reload} />}
    </>
  )
}

function Pair({ item }: { item: Review }) {
  return (
    <div className="app-fields">
      <div className="app-grid">
        <Identifier name={item.clientName} id={item.clientId} />
        <Identifier name={"应用所有方 · " + item.clientOwnerName} id={item.clientOwnerId} />
        {item.publisherDomain && <span>已验证的发布者域名 · {item.publisherDomain}</span>}
      </div>
      <div className="app-grid">
        <Identifier name={item.displayName} id={item.resourceId} />
        <Identifier name={"API 所有方 · " + item.resourceOwnerName} id={item.resourceOwnerId} />
        {item.resourceDomain && <span>API 所有方已验证的域名 · {item.resourceDomain}</span>}
      </div>
      <Identifier name="资源 URI" id={item.resourceUri} />
      <Identifier name="审批组织" id={item.organizationId} />
      <Tag>{item.clientRestricted ? "本应用使用指定权限名单" : "本应用遵循 API 默认规则"}</Tag>
    </div>
  )
}

function Editor(props: Scope & { current: Review; reload: () => void }) {
  const { current, workspace, organizationId, reload } = props
  const { clientId, resourceId, available } = current
  const [rows, set] = useState(current.decisions)
  const [names, remember] = useState<Record<string, string>>(current.selectionNames ?? {})
  const [sample, choose] = useState<Entry>()
  const [editing, setEditing] = useState(false)
  const { review, feedback } = useReview(workspace)
  const offer = rows.find((d) => d.authority === "resource")
  const request = rows.find((d) => d.authority === "client")
  const selected =
    request?.scopes ?? current.selected?.filter((s) => !offer || offer.scopes.includes(s)) ?? []
  const consumer = rows.find((d) => d.authority === "consumer")
  const differences = selectionChanges(
    current.decisions.find((d) => d.authority === "consumer")?.selections,
    consumer?.selections
  )
  const incomplete = consumer?.scopes.some((scope) => !consumer.selections?.some((s) => s.scope === scope))
  const body = { expectedReview: current.review, decisions: changes(current.decisions, rows) }
  const entries = (ids: string[] = []): Entry[] => ids.map((id) => ({ id, displayName: names[id] ?? id }))
  function update(next: Decision) {
    set(rows.map((d) => (d.authority === next.authority ? next : d)))
  }
  function summary(rule: Rule) {
    return (
      <div key={rule.scope}>
        <strong>
          {rule.scope} · {rule.mode === "all" ? "所有符合条件的成员" : "指定成员和组"}
        </strong>
        {rule.mode === "selected" && (
          <>
            {!!rule.memberIds?.length && (
              <div>
                成员
                <Selection items={entries(rule.memberIds)} />
              </div>
            )}
            {!!rule.groupIds?.length && (
              <div>
                成员组
                <Selection items={entries(rule.groupIds)} />
              </div>
            )}
            {!rule.memberIds?.length && !rule.groupIds?.length && (
              <div className="app-danger">空名单，不允许任何成员</div>
            )}
          </>
        )}
      </div>
    )
  }
  const comparison = differences.length > 0 && (
    <fieldset>
      <legend>成员范围变更</legend>
      {differences.map(({ scope, previous, proposed }) => (
        <div key={scope} className="app-grid">
          <div>当前{previous ? summary(previous) : <p>{scope} · 未批准</p>}</div>
          <div>保存后{proposed ? summary(proposed) : <p>{scope} · 未批准</p>}</div>
        </div>
      ))}
    </fieldset>
  )
  function save() {
    review(
      "保存授权决定",
      <div className="app-preview">
        <Pair item={current} />
        {rows.map((d) => (
          <div key={d.authority}>
            <strong>{titles[d.authority]}</strong>
            {d.authority === "resource" && <Tag>{d.useDefaults ? "遵循默认规则" : "仅允许申请所选权限"}</Tag>}
            <p>{d.scopes.join("、") || "不授权"}</p>
            {d.preauthorized && (
              <span className="app-danger">
                {d.offlineConsent
                  ? "代表本组织符合条件的成员批准以上权限，包括离线访问。应用也可以使用成员此前在其他设备上登录时获得的有效凭据申请这些权限。"
                  : "代表本组织符合条件的成员批准以上权限，仅限在线访问。"}
              </span>
            )}
          </div>
        ))}
        {comparison}
        {consumer?.selections?.filter((s) => !differences.some((d) => d.scope === s.scope)).map(summary)}
        <span className="app-danger">
          缩减范围将终止依赖已移除权限的授权和委托。恢复权限不会恢复原授权。
        </span>
      </div>,
      api.putAPIAccess(organizationId, clientId, resourceId, body),
      api.getAPIAccess(organizationId, clientId, resourceId),
      (fresh) => fresh.review === current.review,
      reload
    )
  }
  return (
    <div className="app-fields">
      <Pair item={current} />
      {rows.map((d, i) => {
        const ceiling =
          d.authority === "resource" ? undefined : d.authority === "client" ? offer?.scopes : selected
        return (
          <fieldset key={d.authority}>
            <legend>{titles[d.authority]}</legend>
            {d.authority === "resource" && (
              <Checkbox
                checked={!!d.useDefaults}
                disabled={editing}
                onChange={(e) => {
                  const useDefaults = e.target.checked
                  const scopes = useDefaults
                    ? available.filter((s) => s.clientPolicy === "open").map((s) => s.name).sort()
                    : d.scopes
                  const next = editScopes(current.decisions, rows, i, scopes)
                  next[i] = { ...next[i], useDefaults }
                  set(next)
                }}
              >
                遵循 API 默认规则
              </Checkbox>
            )}
            {available.map((s) => (
              <div key={s.name}>
                <Checkbox
                  disabled={editing || !!d.useDefaults || (!!ceiling && !ceiling.includes(s.name))}
                  checked={d.scopes.includes(s.name)}
                  onChange={(e) => {
                    setEditing(false)
                    set(
                      editScopes(
                        current.decisions,
                        rows,
                        i,
                        e.target.checked
                          ? [...d.scopes, s.name].sort()
                          : d.scopes.filter((v) => v !== s.name)
                      )
                    )
                  }}
                >
                  {s.name} · {s.description} · {consentLabels[s.consentBy ?? "member"]}
                </Checkbox>
              </div>
            ))}
            {d.authority === "consumer" && (
              <Checkbox
                disabled={!d.scopes.length}
                checked={!!d.preauthorized}
                onChange={(e) =>
                  update({
                    ...d,
                    preauthorized: e.target.checked,
                    offlineConsent: e.target.checked && current.offlineEligible,
                  })
                }
              >
                代表本组织符合条件的成员批准所选权限
                {current.offlineEligible ? "，包括成员离线时的持续访问" : "（仅在线访问）"}
              </Checkbox>
            )}
            {d.preauthorized && current.offlineEligible && !d.offlineConsent && (
              <p>原批准仅限在线访问。要批准持续访问，请取消后重新勾选并确认。</p>
            )}
            {d.authority === "consumer" && !d.preauthorized &&
              available.some((s) => d.scopes.includes(s.name) && s.consentBy === "administrator") && (
                <Alert type="warning" title="仅管理员可同意的权限需要代表本组织批准后才能使用" />
              )}
          </fieldset>
        )
      })}
      {consumer && (
        <>
          {!!consumer.scopes.length && (
            <Lists
              {...props}
              key={consumer.scopes.join(",")}
              decision={consumer}
              update={update}
              setEditing={setEditing}
              entries={entries}
              remember={(items) =>
                remember((n) => ({
                  ...n,
                  ...Object.fromEntries(items.map((entry) => [entry.id, entry.displayName])),
                }))
              }
            />
          )}
          {editing ? (
            <Alert type="info" title="请先应用或取消名单编辑" />
          ) : incomplete ? (
            <Alert type="warning" title="成员范围不完整，请重新查询并核对" />
          ) : (
            <>
              {comparison}
              <div>
                <ChooseMember {...props} choose={choose} label="选择成员预览资格" />
              </div>
              {sample && <Preview {...props} member={sample} body={body} names={names} />}
            </>
          )}
        </>
      )}
      <div className="app-actions">
        <Button type="primary" disabled={!!incomplete || editing || !body.decisions.length} onClick={save}>
          核对授权
        </Button>
        <Button onClick={reload}>重新查询</Button>
      </div>
      {feedback}
    </div>
  )
}

function Lists(
  props: Scope & {
    decision: Decision
    update: (d: Decision) => void
    entries: (ids?: string[]) => Entry[]
    remember: (list: Entry[]) => void
    setEditing: (v: boolean) => void
  }
) {
  const { decision: d, update, entries, remember } = props
  const [bulk, select] = useState<string[]>([])
  const [targets, edit] = useState<string[]>([])
  const [members, membersSet] = useState<Entry[]>([])
  const [groups, groupsSet] = useState<Entry[]>([])
  function apply(mode: "all" | "selected", append = false) {
    remember([...members, ...groups])
    update(
      updateLists(d, targets, (old) =>
        mode === "all"
          ? { mode }
          : {
              mode,
              memberIds: [
                ...new Set([...(append ? (old?.memberIds ?? []) : []), ...members.map((m) => m.id)]),
              ],
              groupIds: [
                ...new Set([...(append ? (old?.groupIds ?? []) : []), ...groups.map((g) => g.id)]),
              ],
            }
      )
    )
    edit([])
    select([])
    props.setEditing(false)
  }
  function start(scopes: string[], rule?: Rule) {
    props.setEditing(true)
    membersSet(entries(rule?.memberIds))
    groupsSet(entries(rule?.groupIds))
    edit(scopes)
  }
  return (
    <fieldset>
      <legend>各权限的成员范围</legend>
      {d.scopes.map((scope) => {
        const rule = d.selections?.find((s) => s.scope === scope)
        return (
          <div className="app-actions" key={scope}>
            <Checkbox
              disabled={!!targets.length}
              checked={bulk.includes(scope)}
              onChange={(e) =>
                select(e.target.checked ? [...bulk, scope] : bulk.filter((s) => s !== scope))
              }
            >
              {scope}
            </Checkbox>
            <span>
              {!rule
                ? "待选择"
                : rule.mode === "all"
                  ? "所有符合条件的成员"
                  : (rule.memberIds?.length ?? 0) + " 名成员 · " + (rule.groupIds?.length ?? 0) + " 个组"}
            </span>
            <Button
              disabled={!!targets.length}
              onClick={() => start([scope], rule)}
              aria-label={"设置 " + scope}
            >
              设置范围
            </Button>
          </div>
        )
      })}
      <div>
        <Button disabled={!bulk.length || !!targets.length} onClick={() => start(bulk)}>
          批量设置
        </Button>
      </div>
      {targets.length > 0 && (
        <fieldset>
          <legend>{targets.join("、")}</legend>
          <Selection items={members} remove={(id) => membersSet(members.filter((m) => m.id !== id))} />
          <div>
            <ChooseMember
              {...props}
              excludeDeparted
              selected={members}
              choose={(m) => membersSet([...members, m])}
            />
          </div>
          <Groups {...props} value={groups} change={groupsSet} />
          {!members.length && !groups.length && (
            <Alert type="warning" title="使用空名单将阻止所有成员获得这些权限" />
          )}
          <div className="app-actions">
            <Button onClick={() => apply("selected")}>使用此名单</Button>
            <Button
              disabled={
                (!members.length && !groups.length) ||
                targets.some((scope) => d.selections?.some((s) => s.scope === scope && s.mode === "all"))
              }
              onClick={() => apply("selected", true)}
            >
              加入已有名单
            </Button>
            <Button onClick={() => apply("all")}>允许全体</Button>
            <Button
              onClick={() => {
                edit([])
                props.setEditing(false)
              }}
            >
              取消编辑
            </Button>
          </div>
        </fieldset>
      )}
    </fieldset>
  )
}

function Preview({
  workspace,
  organizationId,
  current,
  member,
  body,
  names,
}: Scope & {
  current: Review
  member: Entry
  body: Models["APIAccessChange"]
  names: Record<string, string>
}) {
  const { clientId, resourceId } = current
  const call = api.previewMemberAPIAccess(organizationId, clientId, resourceId, member.id, body)
  const { data, status, reload } = useQuery(workspace, member.id + JSON.stringify(body), (csrf, signal) =>
    call(csrf, signal, {})
  )
  const matches = (list: Models["APIScopeMatch"][]) => (
    <>
      {!list.length && <span>无权限</span>}
      {list.map((m) => (
        <div key={m.scope}>
          <Tag color={m.eligible ? "green" : "default"}>
            {m.scope} · {m.eligible ? "符合" : "不符合"}
          </Tag>
          {m.mode === "all" ? "全体" : m.direct ? "直接匹配" : ""}
          {m.groupIds?.map((id) => (
            <Identifier key={id} name={names[id] ?? "匹配组"} id={id} />
          ))}
        </div>
      ))}
    </>
  )
  return (
    <fieldset>
      <legend>成员资格预览</legend>
      <Identifier name={member.displayName} id={member.id} />
      {status}
      {data && (
        <>
          <span>
            {data.blocked ? "成员登录受限" : "成员未停用"} ·{" "}
            {data.admitted ? "在应用登录范围内" : "不在应用登录范围内"}
          </span>
          <div className="app-grid">
            <div>当前{matches(data.before)}</div>
            <div>保存后{matches(data.after)}</div>
          </div>
        </>
      )}
      <div>
        <Button onClick={reload}>刷新预览</Button>
      </div>
    </fieldset>
  )
}

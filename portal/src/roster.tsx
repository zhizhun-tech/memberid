import { Alert, Button, Checkbox, Empty, Input, Tag } from "antd"
import { useState } from "react"
import {
  client,
  headers,
  member,
  organization,
  useRead,
  useReview,
  useCursor,
  type Scope,
  type People,
} from "./people.tsx"
import type { ProfileProps } from "./members.tsx"

export const groups = `${organization}/groups` as const
export const group = `${groups}/{groupId}` as const
const roster = `${group}/members` as const
const membership = `${roster}/{memberId}` as const
const assignments = `${member}/groups` as const
type Row = People["GroupMember"] | People["MemberGroup"]
type Edit = { item: Row; add: boolean }
type Target = Scope &
  (
    | { record: People["GroupDetail"]; groupId: string; reload: () => void }
    | { memberId: string; record: People["Member"]; reload: () => void }
  )

export function GroupMembers(props: Extract<Target, { groupId: string }>) {
  return <Roster target={props} />
}

export function MemberGroups(props: ProfileProps & { record: People["Member"] }) {
  const [revision, reset] = useState(0)
  return <Roster key={revision} target={{ ...props, reload: () => reset((r) => r + 1) }} />
}

function Roster({ target }: { target: Target }) {
  const { workspace, organizationId } = target
  const [candidates, choose] = useState(false)
  const [q, setQuery] = useState("")
  const [draft, edit] = useState("")
  const [selected, select] = useState<Edit[]>([])
  const [preview, show] = useState(false)
  const cursor = useCursor()
  const byGroup = "groupId" in target
  const noun = byGroup ? "成员" : "成员组"
  const { data, status, reload } = useRead<{ items: Row[]; nextAfter?: string }>(
    workspace,
    JSON.stringify([q, candidates, cursor.after]),
    (signal) => {
      const header = headers(workspace),
        query = { q: q || undefined, after: cursor.after }
      if (byGroup) {
        const params = { header, path: { organizationId, groupId: target.groupId }, query }
        return candidates
          ? client.GET(`${group}/candidates`, { params, signal })
          : client.GET(roster, { params, signal })
      }
      const params = { header, path: { organizationId, memberId: target.memberId }, query }
      return candidates
        ? client.GET(`${assignments}/candidates`, { params, signal })
        : client.GET(assignments, { params, signal })
    }
  )
  if (preview) return <Plan target={target} edits={selected} cancel={() => show(false)} />
  function toggle(item: Row, checked: boolean) {
    select((changes) =>
      checked
        ? [...changes, { item, add: candidates }]
        : changes.filter((c) => c.item.id !== item.id)
    )
  }
  return (
    <>
      <form
        className="people-tools"
        onSubmit={(e) => {
          e.preventDefault()
          cursor.reset()
          setQuery(draft.trim())
          reload()
        }}
      >
        <label className="people-label grow">
          {noun}名称或 ID
          <Input allowClear value={draft} maxLength={128} onChange={(e) => edit(e.target.value)} />
        </label>
        <Button htmlType="submit">查询</Button>
      </form>
      <div className="people-section">
        <div className="people-title">
          <div className="people-tools">
            {[false, true].map((value) => (
              <Button
                key={String(value)}
                type={value === candidates ? "primary" : "default"}
                aria-pressed={value === candidates}
                onClick={() => {
                  choose(value)
                  cursor.reset()
                }}
              >
                {value ? "待加入" : "已加入"}
              </Button>
            ))}
          </div>
          <div className="people-tools">
            <span>已选 {selected.length} / 50</span>
            <Button disabled={!selected.length} onClick={() => select([])}>
              清空选择
            </Button>
            <Button type="primary" disabled={!selected.length} onClick={() => show(true)}>
              预览变更
            </Button>
          </div>
        </div>
        {selected.map(({ item, add }) => (
          <Tag
            key={item.id}
            closable
            onClose={(e) => {
              e.preventDefault()
              toggle(item, false)
            }}
          >
            {add ? "加入" : "移除"} · {item.displayName}
          </Tag>
        ))}
        {status}
        {data?.items.length === 0 && <Empty description={"没有匹配的" + noun} />}
        {data?.items.map((item) => {
          const choice = selected.find((c) => c.item.id === item.id)
          return (
            <div className="people-row" key={item.id}>
              <Checkbox
                checked={!!choice}
                disabled={!choice && selected.length >= 50}
                onChange={(e) => toggle(item, e.target.checked)}
              >
                {item.displayName}
                <code>{item.id}</code>
              </Checkbox>
              {"memberCount" in item && <small>{item.memberCount} 名成员</small>}
            </div>
          )
        })}
        {data && cursor.controls(data.nextAfter)}
      </div>
    </>
  )
}

function Plan({ target, edits, cancel }: { target: Target; edits: Edit[]; cancel: () => void }) {
  const { workspace, organizationId, reload } = target
  const { review, feedback } = useReview(workspace)
  const header = headers(workspace)
  const selected = (add: boolean) => edits.filter((c) => c.add === add).map((c) => c.item)
  const added = selected(true),
    removed = selected(false)
  const add = added.map((i) => i.id),
    remove = removed.map((i) => i.id)
  const revisions = (items: Row[]) =>
    items.map((item) => {
      if (!("revision" in item)) throw new Error("Missing group revision")
      return { id: item.id, revision: item.revision }
    })
  const transfer =
    "memberId" in target ? { add: revisions(added), remove: revisions(removed) } : undefined
  type Evidence = Pick<People["GroupRemovalPreview"], "effects" | "review"> & {
    unchanged?: string[]
  }
  const { data, status } = useRead<Evidence>(workspace, target.record.id, (signal) => {
    if ("groupId" in target) {
      if (!remove.length) return Promise.resolve({ data: { review: "", effects: [] } })
      return client.POST(`${roster}/preview`, {
        params: { header, path: { organizationId, groupId: target.groupId } },
        body: { revision: target.record.revision, remove },
        signal,
      })
    }
    return client.POST(`${assignments}/preview`, {
      params: { header, path: { organizationId, memberId: target.memberId } },
      body: transfer!,
      signal,
    })
  })
  const details = (
    <>
      <strong>
        {target.record.displayName} · {target.record.id}
      </strong>
      {edits.map(({ add, item }) => (
        <p key={item.id}>
          {data?.unchanged?.includes(item.id) ? "不变" : add ? "加入" : "移除"} · {item.displayName}{" "}
          · {item.id}
        </p>
      ))}
      {data && <Effects effects={data.effects} />}
    </>
  )
  function confirm(evidence: Evidence) {
    const common = { title: "变更成员关系", details, done: reload, failed: reload }
    if ("groupId" in target) {
      const path = { organizationId, groupId: target.groupId }
      const { revision } = target.record
      const check = async (signal: AbortSignal) =>
        (await client.GET(group, { params: { header, path }, signal })).data?.revision === revision
      const removalReview = evidence.review || undefined
      if (edits.length === 1) {
        const one = { ...path, memberId: edits[0].item.id }
        review({
          ...common,
          check,
          send: (signal, c) =>
            edits[0].add
              ? client.PUT(membership, {
                  params: { path: one, header: headers(workspace, c) },
                  body: { revision },
                  signal,
                })
              : client.DELETE(membership, {
                  params: { path: one, header: headers(workspace, c) },
                  body: { revision, removalReview },
                  signal,
                }),
        })
      } else {
        review({
          ...common,
          check,
          send: (signal, c) =>
            client.PATCH(roster, {
              params: { path, header: headers(workspace, c) },
              body: { revision, add, remove, removalReview },
              signal,
            }),
        })
      }
    } else {
      const path = { organizationId, memberId: target.memberId }
      review({
        ...common,
        check: async (signal) =>
          (
            await client.POST(`${assignments}/preview`, {
              params: { path, header },
              body: transfer!,
              signal,
            })
          ).data?.review === evidence.review,
        send: (signal, c) =>
          client.PATCH(assignments, {
            params: { path, header: headers(workspace, c) },
            body: { ...transfer, review: evidence.review },
            signal,
          }),
      })
    }
  }
  return (
    <div className="people-section">
      {details}
      {status}
      <div className="people-tools">
        <Button onClick={cancel}>返回选择</Button>
        <Button onClick={reload}>重新加载名单</Button>
        <Button
          type="primary"
          disabled={!data || (!data.review && (!!remove.length || !!transfer))}
          onClick={() => data && confirm(data)}
        >
          确认变更
        </Button>
      </div>
      {feedback}
    </div>
  )
}

function Effects({ effects }: { effects: People["GroupRemovalEffect"][] }) {
  return (
    <>
      <h3>应用权限影响</h3>
      {!effects?.length && <p>未发现移除造成的权限损失</p>}
      {effects?.map((e, i) => (
        <div key={i}>
          <strong>
            {e.application.displayName} · {e.application.protocol}
          </strong>{" "}
          <code>{e.application.id}</code>
          <p>成员 ID {e.memberId}</p>
          {e.kind === "visibility" ? (
            <p>
              {e.gained ? "新增" : "取消"}成员组可见性 {e.visibleGroupId}
            </p>
          ) : (
            <>
              <p>
                {e.kind === "scope"
                  ? [e.resourceName, e.resourceId, e.scope].join(" · ")
                  : "应用准入"}
              </p>
              <p>
                {e.gained
                  ? "新增资格"
                  : !e.direct && !e.remaining?.length
                    ? "失去最后一条授权路径"
                    : "保留资格"}
              </p>
              {e.direct && <p>直接授权</p>}
              {e.remaining?.map((g) => (
                <p key={g.id}>
                  成员组 · {g.displayName} · {g.id}
                </p>
              ))}
            </>
          )}
        </div>
      ))}
      {!!effects?.length && (
        <Alert
          type="warning"
          title="失去最后一条授权路径可能撤销现有授权。重新加入不会恢复已撤销的授权。"
        />
      )}
    </>
  )
}

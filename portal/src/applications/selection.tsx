import { groups } from "../roster.tsx"
import { Button, Input, Modal } from "antd"
import { useState } from "react"
import { client, headers, members, useCursor, useRead } from "../people.tsx"
import { Identifier, type Scope } from "./tasks.tsx"
import type { Models } from "./transport.ts"

export type Entry = Models["AdmissionEntry"]

export function Selection({ items, remove }: { items: Entry[]; remove?: (id: string) => void }) {
  return (
    <ul className="app-list">
      {items.map((row) => (
        <li key={row.id}>
          <Identifier name={row.displayName} id={row.id} />
          {remove && (
            <Button aria-label={"移除 " + row.displayName} onClick={() => remove(row.id)}>
              移除
            </Button>
          )}
        </li>
      ))}
    </ul>
  )
}

export function ChooseMember({
  workspace,
  organizationId,
  choose,
  selected = [],
  excludeDeparted = false,
  label = "选择成员",
}: Scope & {
  choose: (value: Entry) => void
  selected?: Entry[]
  label?: string
  excludeDeparted?: boolean
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button onClick={() => setOpen(true)}>{label}</Button>
      {open && (
        <Modal open footer={null} title={label} onCancel={() => setOpen(false)}>
          <MemberList
            workspace={workspace}
            organizationId={organizationId}
            selected={selected}
            excludeDeparted={excludeDeparted}
            choose={(entry) => {
              setOpen(false)
              choose(entry)
            }}
          />
        </Modal>
      )}
    </>
  )
}

function MemberList({
  workspace,
  organizationId,
  choose,
  selected,
  excludeDeparted,
}: Scope & { choose: (entry: Entry) => void; selected: Entry[]; excludeDeparted: boolean }) {
  const [filter, search] = useState("")
  const cursor = useCursor()
  const { data, status } = useRead(
    workspace,
    JSON.stringify([organizationId, filter, cursor.after]),
    (signal) =>
      client.GET(members, {
        params: {
          header: headers(workspace),
          path: { organizationId },
          query: { q: filter || undefined, after: cursor.after, limit: 8 },
        },
        signal,
      })
  )
  return (
    <div className="app-fields">
      <Input.Search
        aria-label="查找成员"
        placeholder="查找成员"
        allowClear
        onSearch={(v) => {
          cursor.reset()
          search(v.trim())
        }}
      />
      {status}
      {data && (
        <>
          <ul className="app-list">
            {data.items.map((row) => (
              <li key={row.id}>
                <Identifier
                  name={
                    row.displayName + (row.blockSources?.includes("externalDeparture") ? " · 已离职" : "")
                  }
                  id={row.id}
                />
                <Button
                  aria-label={"选择 " + row.displayName}
                  disabled={
                    (excludeDeparted && row.blockSources?.includes("externalDeparture")) ||
                    selected.some((it) => it.id === row.id)
                  }
                  onClick={() => choose({ id: row.id, displayName: row.displayName })}
                >
                  选择
                </Button>
              </li>
            ))}
          </ul>
          {!data.items.length && <span>没有匹配的成员</span>}
          {cursor.controls(data.nextAfter)}
        </>
      )}
    </div>
  )
}

export function Groups(props: Scope & { value: Entry[]; change: (entries: Entry[]) => void }) {
  const { value, change } = props
  const [open, setOpen] = useState(false)
  return (
    <fieldset>
      <legend>成员组</legend>
      <Selection items={value} remove={(key) => change(value.filter((v) => v.id !== key))} />
      <div>
        <Button onClick={() => setOpen(true)}>添加成员组</Button>
      </div>
      {open && (
        <Modal open footer={null} title="选择成员组" onCancel={() => setOpen(false)}>
          <GroupList
            {...props}
            choose={(entry) => {
              change([...value, entry])
              setOpen(false)
            }}
          />
        </Modal>
      )}
    </fieldset>
  )
}
function GroupList({
  workspace,
  organizationId,
  value,
  choose,
}: Scope & { value: Entry[]; choose: (v: Entry) => void }) {
  const cursor = useCursor()
  const [q, set] = useState("")
  const { data, status } = useRead(workspace, JSON.stringify([organizationId, q, cursor.after]), (signal) =>
    client.GET(groups, {
      params: {
        header: headers(workspace),
        path: { organizationId },
        query: { q: q || undefined, after: cursor.after },
      },
      signal,
    })
  )
  return (
    <div className="app-fields">
      <Input.Search
        aria-label="查找成员组"
        placeholder="查找成员组"
        allowClear
        onSearch={(v) => {
          cursor.reset()
          set(v.trim())
        }}
      />
      {status}
      {data && (
        <>
          <ul className="app-list">
            {data.items.map((row) => (
              <li key={row.id}>
                <Identifier name={row.displayName} id={row.id} />
                <Button
                  aria-label={"选择 " + row.displayName}
                  disabled={value.some((it) => it.id === row.id)}
                  onClick={() => choose({ id: row.id, displayName: row.displayName })}
                >
                  选择
                </Button>
              </li>
            ))}
          </ul>
          {!data.items.length && <span>没有匹配的成员组</span>}
          {cursor.controls(data.nextAfter)}
        </>
      )}
    </div>
  )
}

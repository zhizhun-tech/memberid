import { Button, Input, Modal } from "antd"
import { useState } from "react"
import { client, headers, members, useCursor, useRead } from "../people.tsx"
import { Identifier, type Scope, uuid } from "./tasks.tsx"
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
  label = "选择成员",
}: Scope & { choose: (value: Entry) => void; selected?: Entry[]; label?: string }) {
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
}: Scope & { choose: (entry: Entry) => void; selected: Entry[] }) {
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
                <Identifier name={row.displayName} id={row.id} />
                <Button
                  aria-label={"选择 " + row.displayName}
                  disabled={selected.some((it) => it.id === row.id)}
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

export function Groups({ value, change }: { value: Entry[]; change: (entries: Entry[]) => void }) {
  const [id, setId] = useState("")
  return (
    <fieldset>
      <legend>成员组</legend>
      <Selection items={value} remove={(key) => change(value.filter((v) => v.id !== key))} />
      <div className="app-actions">
        <Input
          style={{ width: "min(22rem,100%)" }}
          aria-label="成员组 ID"
          placeholder="成员组 ID"
          value={id}
          onChange={(e) => setId(e.target.value.trim())}
        />
        <Button
          disabled={!uuid.test(id) || value.some((row) => row.id === id)}
          onClick={() => {
            change([...value, { id, displayName: "成员组" }])
            setId("")
          }}
        >
          添加成员组
        </Button>
      </div>
    </fieldset>
  )
}

import { Button, Select } from "antd"
import { useState } from "react"
import { client, headers, organizations, useRead, type Scope } from "./people.tsx"

export type PickerProps = Scope & { select: (id: string) => void }

export default function OrganizationPicker({ workspace, organizationId, select }: PickerProps) {
  const [after, setAfter] = useState<string>()
  const page = useRead(workspace, organizationId + (after ?? ""), (signal) =>
    client.GET(organizations, {
      params: { header: headers(workspace), query: { after, limit: 100 } },
      signal,
    })
  )
  const current = page.data?.items.find((org) => org.id === organizationId)
  return (
    <div className="people-scope">
      <strong>当前组织</strong>
      {workspace.session.actor.platform ? (
        <>
          <Select
            aria-label="当前组织"
            value={organizationId}
            style={{ width: "min(100%, 24rem)" }}
            showSearch={{ optionFilterProp: "label" }}
            labelRender={({ value }) => current?.displayName || String(value)}
            loading={page.loading}
            onChange={select}
            options={page.data?.items.map((org) => ({
              value: org.id,
              label: org.displayName + " · " + org.id,
            }))}
          />
          {after && <Button onClick={() => setAfter(undefined)}>首页</Button>}
          {page.data?.nextAfter && (
            <Button onClick={() => setAfter(page.data?.nextAfter)}>下一页</Button>
          )}
        </>
      ) : (
        <strong>{current?.displayName}</strong>
      )}
      <code>{organizationId}</code>
      {page.status}
    </div>
  )
}

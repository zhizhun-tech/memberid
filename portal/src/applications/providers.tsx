import { Select } from "antd"
import { client, headers, useRead, type Scope } from "../people.tsx"
import { providers } from "../providers.tsx"
import type { Models } from "./transport.ts"

export function useProviders({ workspace, organizationId }: Scope) {
  return useRead(workspace, organizationId, (signal) =>
    client.GET(providers, { params: { header: headers(workspace), path: { organizationId } }, signal })
  )
}
export function SourceChoices({
  items,
  kind,
  label,
  value,
  update,
}: {
  items: Models["IdentityProvider"][]
  kind: Models["ProviderKind"]
  label: string
  value: string[]
  update: (value: string[]) => void
}) {
  return (
    <label>
      {label}身份源（不选则允许全部）
      <Select
        mode="multiple"
        style={{ minWidth: 0, width: "100%" }}
        aria-label={label + "身份源"}
        showSearch={{ optionFilterProp: "label" }}
        placeholder="全部身份源"
        value={value}
        onChange={update}
        options={items
          .filter((i) => i.type === kind)
          .map((i) => ({
            value: i.id,
            label: i.displayName + (i.enabled ? "" : " · 已停用") + " · " + i.id,
          }))}
      />
    </label>
  )
}

import { Tabs } from "antd"
import { Registrations } from "./oidc.tsx"
import { OIDCUses } from "./consumers.tsx"
import { Destinations } from "./destinations.tsx"
import type { Scope } from "./tasks.tsx"
import "./applications.css"

export default function Applications(props: Scope) {
  const platform = props.workspace.session.actor.platform
  return (
    <section className="app-panel" aria-label="应用管理">
      <Tabs
        destroyOnHidden
        items={[
          { key: "owned", label: "OIDC 应用", children: <Registrations {...props} /> },
          { key: "use", label: "OIDC 接入", children: <OIDCUses {...props} /> },
          ...(platform
            ? [
                { key: "all", label: "平台应用", children: <Registrations {...props} global /> },
                { key: "logout", label: "私网退出地址", children: <Destinations {...props} /> },
              ]
            : []),
        ]}
      />
    </section>
  )
}

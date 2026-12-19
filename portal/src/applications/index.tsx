import { Tabs } from "antd"
import { Registrations } from "./oidc.tsx"
import { OIDCUses } from "./consumers.tsx"
import { Federation, SAMLUses } from "./federation.tsx"
import { Resources } from "./resources.tsx"
import { Approvals } from "./approvals.tsx"
import { Delegations } from "./delegations.tsx"
import { Authority } from "./authority.tsx"
import { DirectoryGrants } from "./directory.tsx"
import { Destinations } from "./destinations.tsx"
import { enrollmentLink, type Scope } from "./tasks.tsx"
import "./applications.css"

export default function Applications(props: Scope) {
  const platform = props.workspace.session.actor.platform
  const link = enrollmentLink()
  return (
    <section className="app-panel" aria-label="应用管理">
      <Tabs
        destroyOnHidden
        defaultActiveKey={link?.protocol === "saml" ? "samlUse" : link ? "use" : "owned"}
        onChange={() => {
          if (enrollmentLink()) history.replaceState(null, "", "/applications")
        }}
        items={[
          { key: "owned", label: "OIDC 应用", children: <Registrations {...props} /> },
          { key: "use", label: "OIDC 接入", children: <OIDCUses {...props} /> },
          { key: "directory", label: "目录授权", children: <DirectoryGrants {...props} /> },
          { key: "saml", label: "SAML 应用", children: <Federation {...props} /> },
          { key: "samlUse", label: "SAML 接入", children: <SAMLUses {...props} /> },
          { key: "resources", label: "API 资源", children: <Resources {...props} /> },
          { key: "access", label: "API 授权", children: <Approvals {...props} /> },
          { key: "delegations", label: "API 委托", children: <Delegations {...props} /> },
          { key: "identity", label: "应用身份", children: <Authority {...props} /> },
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

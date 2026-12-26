import { Tabs, Typography } from "antd"
import { Registrations } from "./oidc.tsx"
import { LoginPolicy, OIDCUses } from "./consumers.tsx"
import { Federation, SAMLUses } from "./federation.tsx"
import { Resources } from "./resources.tsx"
import { Domains } from "./domains.tsx"
import { Approvals } from "./approvals.tsx"
import { Delegations } from "./delegations.tsx"
import { Authority } from "./authority.tsx"
import { Services } from "./services.tsx"
import { DirectoryGrants } from "./directory.tsx"
import { Destinations } from "./destinations.tsx"
import { enrollmentLink, type Scope } from "./tasks.tsx"
import "./applications.css"

import { pages, linkTo, type Page } from "../navigation.ts"

type Options = Scope & { page: Page }

export default function Applications({ page, ...scope }: Options) {
  const link = enrollmentLink()
  function panel() {
    switch (page) {
      case "clients":
        return <Registrations {...scope} global />
      case "platformIdentity":
      case "identity":
        return <Authority {...scope} />
      case "logout":
        return <Destinations {...scope} />
      case "directory":
        return <DirectoryGrants {...scope} />
      case "approvals":
        return <Approvals key={scope.organizationId} {...scope} />
      case "delegations":
        return <Delegations {...scope} />
      case "services":
        return <Services {...scope} />
      case "resources":
        return <Resources key={scope.organizationId} {...scope} />
      case "domains":
        return <Domains key={scope.organizationId} {...scope} />
      case "policy":
        return <LoginPolicy {...scope} />
      case "uses":
      case "owned": {
        const use = page === "uses"
        return (
          <Tabs
            destroyOnHidden
            defaultActiveKey={link?.protocol ?? "oidc"}
            onChange={() => {
              if (link) history.replaceState(null, "", linkTo("uses", scope.organizationId))
            }}
            items={[
              {
                key: "oidc",
                label: "OIDC",
                children: use ? <OIDCUses {...scope} /> : <Registrations {...scope} />,
              },
              {
                key: "saml",
                label: "SAML",
                children: use ? <SAMLUses {...scope} /> : <Federation {...scope} />,
              },
            ]}
          />
        )
      }
    }
  }
  return (
    <section className="app-panel" aria-label={pages[page][0]}>
      {["clients", "uses", "owned"].includes(page) && (
        <Typography.Title level={4}>
          {page === "clients" ? "OIDC 应用" : pages[page][0]}
        </Typography.Title>
      )}
      {panel()}
    </section>
  )
}

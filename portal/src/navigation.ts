import type { Session } from "./bff.ts"

type Actor = Session["actor"]

export const pages = {
  organizations: ["组织管理", "/organizations"],
  allMembers: ["成员管理", "/members"],
  clients: ["应用管理", "/applications"],
  audit: ["审计日志", "/history"],
  platformAdmins: ["平台管理员", "/administrators"],
  platformIdentity: ["应用身份授权", "/applications", "platform-identity"],
  logout: ["私网退出地址", "/applications", "logout"],
  members: ["成员", "/members"],
  groups: ["成员组", "/groups"],
  identity: ["应用身份", "/applications", "identity"],
  services: ["服务身份", "/applications", "services"],
  providers: ["身份源管理", "/providers"],
  uses: ["使用的应用", "/applications", "uses"],
  owned: ["注册的应用", "/applications", "owned"],
  resources: ["API 资源", "/applications", "resources"],
  directory: ["目录授权", "/applications", "directory"],
  approvals: ["API 授权", "/applications", "approvals"],
  delegations: ["API 委托", "/applications", "delegations"],
  history: ["审计日志", "/history"],
  settings: ["基本信息", "/organizations"],
  domains: ["域名验证", "/organizations", "domains"],
  admins: ["管理员", "/administrators"],
  policy: ["登录策略", "/organizations", "policy"],
  account: ["个人账户", "/account"],
  session: ["登录会话", "/session"],
} as const

export type Page = keyof typeof pages
export const platformPages: Page[] = [
  "organizations",
  "allMembers",
  "clients",
  "audit",
  "platformAdmins",
  "platformIdentity",
  "logout",
]
const organizationPages: Page[] = [
  "members",
  "groups",
  "identity",
  "services",
  "providers",
  "uses",
  "owned",
  "resources",
  "directory",
  "approvals",
  "delegations",
  "history",
  "settings",
  "domains",
  "admins",
  "policy",
]

export const resourceID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/

export function enrollment(params: URLSearchParams) {
  for (const protocol of ["oidc", "saml"] as const) {
    const id = params.get(protocol)
    if (
      id &&
      resourceID.test(id) &&
      params.getAll(protocol).length === 1 &&
      [...params.keys()].every((key) => key === protocol || key === "org")
    )
      return { protocol, id }
  }
}

export function linkTo(page: Page, org?: string) {
  const [, path, view] = pages[page]
  const params = new URLSearchParams()
  if (org && !platformPages.includes(page)) params.set("org", org)
  if (view) params.set("view", view)
  return path + (params.size ? "?" + params : "")
}

export function resolvePage(actor: Actor, url: URL) {
  const { pathname, searchParams: params } = url
  const requested = params.get("org")
  if (
    requested !== null &&
    (!resourceID.test(requested) ||
      params.getAll("org").length !== 1 ||
      (!actor.platform && requested !== actor.organizationId))
  )
    return
  const invite = pathname === "/applications" ? enrollment(params) : undefined
  const org = requested ?? (actor.platform ? undefined : actor.organizationId)
  const pagesForScope = org ? organizationPages : platformPages
  const view = params.get("view")
  // Legacy direct links to organization-only tools need a target on the platform.
  const destination =
    !org && view === null
      ? pathname === "/groups"
        ? "groups"
        : pathname === "/providers"
          ? "providers"
          : undefined
      : undefined
  let page: Page | undefined
  if (destination) page = "organizations"
  else if (invite) page = org ? "uses" : "organizations"
  else if (pathname === "/account" || pathname === "/session")
    page = pathname === "/account" ? "account" : "session"
  else if (pathname === "/") page = org ? "members" : "organizations"
  else
    page = pagesForScope.find((key) => {
      const [, path, sub] = pages[key]
      return pathname === path && (sub ?? null) === view
    })
  // Existing organization links without an explicit view open registrations.
  if (!page && org && pathname === "/applications" && !view) page = "owned"
  if (!page || (page === "directory" && actor.platform && org === actor.organizationId)) return
  return { page, org, invite, destination } as const
}

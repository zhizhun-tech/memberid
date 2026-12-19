export type View =
  | "organization"
  | "members"
  | "groups"
  | "providers"
  | "api-resources"
  | "oidc-applications"
  | "saml-service-providers"
  | "events"
  | "authentication-events"

export type Route = {
  view?: View
  org?: string
  member?: string
  group?: string
  q?: string
  status?: string
  administrator?: string
  after?: string
  before?: string
  used?: boolean
  join?: string
  provider?: string
  serviceProvider?: string
  target?: string
  action?: string
}

export function routeURL(route: Route): string {
  const { view = "organization", org, member } = route
  let path = org ? `/organizations/${encodeURIComponent(org)}` : ""
  if (view === "organization") path ||= "/organizations"
  else path += `/${view}`
  if (view === "members" && org && member)
    path += `/${encodeURIComponent(member)}`
  if (view === "groups" && org && route.group)
    path += `/${encodeURIComponent(route.group)}`

  const query = new URLSearchParams()
  if (view === "members" && !member) {
    for (const key of ["q", "status", "administrator", "after"] as const)
      if (route[key]) query.set(key, route[key])
  } else if (view === "groups" && org) {
    if (!route.group && route.q) query.set("q", route.q)
    if (route.after) query.set("after", route.after)
  } else if (view === "oidc-applications") {
    if (route.join) query.set("join", route.join)
    else if (org && route.used) query.set("tab", "used")
  } else if (view === "providers" && org) {
    if (route.provider) query.set("providerId", route.provider)
  } else if (view === "saml-service-providers") {
    if (route.join) query.set("join", route.join)
    else if (org && route.used) query.set("tab", "used")
    if (route.after) query.set("after", route.after)
    if (org && route.serviceProvider)
      query.set("serviceProviderId", route.serviceProvider)
  } else if (view === "events") {
    if (route.target) query.set("memberId", route.target)
    if (route.group) query.set("groupId", route.group)
    if (route.action) query.set("action", route.action)
    if (route.before) query.set("before", route.before)
  } else if (!org && route.after) query.set("after", route.after)
  return path + (query.size ? `?${query}` : "")
}

export function parseRoute(location: string) {
  const separator = location.indexOf("?")
  const path = separator < 0 ? location : location.slice(0, separator)
  const search = separator < 0 ? "" : location.slice(separator + 1)
  const query = new URLSearchParams(search)
  if (path === "/")
    return {
      root: true,
      view: "organization" as View,
      org: "",
      member: "",
      group: "",
      query,
    }
  const match =
    /^(?:\/(organizations|members|groups|providers|api-resources|oidc-applications|saml-service-providers|events|authentication-events)|\/organizations\/([A-Za-z0-9_-]+)(?:\/(members|groups|providers|api-resources|oidc-applications|saml-service-providers|events|authentication-events)(?:\/([A-Za-z0-9_-]+))?)?)$/.exec(
      path
    )
  if (!match || (match[4] && match[3] !== "members" && match[3] !== "groups"))
    return null
  const view = (match[3] ||
    (match[1] === "organizations" ? "organization" : match[1]) ||
    "organization") as View
  return {
    root: false,
    view,
    org: match[2] ?? "",
    member: view === "members" ? (match[4] ?? "") : "",
    group: view === "groups" ? (match[4] ?? "") : "",
    query,
  }
}

export function organizationSwitchRoute(
  route: NonNullable<ReturnType<typeof parseRoute>>,
  org: string
): Route {
  const { view, query } = route
  if (
    org &&
    (view === "oidc-applications" || view === "saml-service-providers")
  )
    return { view, org, join: query.get("join") || undefined }
  return { view, org }
}

export function isOrganizationDetail(route: Route): boolean {
  return (route.view ?? "organization") === "organization" && !!route.org
}

export function memberListLocation(value: unknown): string | undefined {
  if (typeof value !== "string") return
  const route = parseRoute(value)
  if (route?.view === "members" && !route.member) return value
}

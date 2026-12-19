import type { Models } from "./transport.ts"

export function publicCertificates(input: string) {
  const block = /-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----/g
  const items = input.match(block) ?? []
  if (input.replace(block, "").trim() || items.length > 4) return undefined
  return items
}

export function validTemplate(value: string) {
  return (
    !value ||
    (value.length <= 73 && /^([a-zA-Z0-9][a-zA-Z0-9._-]*)?\{username\}[a-zA-Z0-9._-]*$/.test(value))
  )
}

export function eligibleRules(
  current: Pick<Models["SAMLProvider"], "usernameOrganizations"> | undefined,
  organizationId: string,
  mode: Models["SAMLProvider"]["enrollmentMode"],
  ids: string[]
) {
  const organizations = current?.usernameOrganizations ?? [{ organizationId, displayName: "当前组织" }]
  return organizations.filter(
    (org) => org.organizationId === organizationId || mode === "open" || ids.includes(org.organizationId)
  )
}

export function enrollmentChange(
  current: Pick<Models["SAMLProvider"], "enrollmentMode" | "approvedOrganizationIds"> | undefined,
  mode: Models["SAMLProvider"]["enrollmentMode"],
  ids: string[]
) {
  if (
    current &&
    current.enrollmentMode !== "ownerOnly" &&
    (mode === "ownerOnly" ||
      (mode === "selected" &&
        (current.enrollmentMode === "open" ||
          current.approvedOrganizationIds?.some((id) => !ids.includes(id)))))
  )
    return "未获准的组织将失去接入和用户名映射。重新开放不会恢复。"
  if (mode === "open" && current?.enrollmentMode !== "open") return "所有组织均可自行接入。"
  return ""
}

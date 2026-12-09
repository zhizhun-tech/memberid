export const enrollmentModes = {
  ownerOnly: "仅归属组织",
  selected: "指定组织",
  open: "所有组织",
}

export type EnrollmentMode = keyof typeof enrollmentModes

export function approvalIds(text: string) {
  return text.split(/\s+/).filter(Boolean)
}

export function enrollmentWarning(
  item: SAMLServiceProvider | undefined,
  mode: EnrollmentMode,
  ids: string[]
) {
  if (!item || item.enrollmentMode === "ownerOnly") return ""
  if (mode === "ownerOnly")
    return "保存后将清空名单并取消所有外部组织的启用。再次开放后，各组织需要重新启用。"
  if (mode === "open" && item.enrollmentMode === "selected")
    return "保存后将清空名单，所有组织均可通过分享链接自行启用。"
  if (
    mode === "selected" &&
    (item.enrollmentMode === "open" ||
      item.approvedOrganizationIds?.some((id) => !ids.includes(id)))
  )
    return "保存后将取消名单外组织的启用。重新加入名单后，这些组织需要再次启用。"
  return ""
}

export type SAMLServiceProvider = {
  id: string
  displayName: string
  organizationId: string
  entityId: string
  acsUrl: string
  nameIdFormat: "persistent" | "unspecified"
  enabled: boolean
  allowUnsignedRequests: boolean
  signingCertificates: string[] | null
  enrollmentMode: EnrollmentMode
  approvedOrganizationIds?: string[]
  preauthorized: boolean
  attributes: string[] | null
  revision: number
  retired: boolean
}

export type SAMLDirectory = {
  items: SAMLServiceProvider[]
  nextAfter?: string
}

// Reject extra material instead of silently discarding a private key or a
// damaged certificate block. The server validates the actual public keys.
export function signingCertificates(value: string): string[] {
  const certificates =
    value.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
    ) ?? []
  const remainder = value
    .replace(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
      ""
    )
    .trim()
  if (remainder || certificates.length > 4)
    throw new Error("请填写最多 4 个完整的 PEM 公共证书，不要填写私钥。")
  return certificates
}

export function registrationInput(item: SAMLServiceProvider) {
  const {
    id,
    displayName,
    entityId,
    acsUrl,
    nameIdFormat,
    enabled,
    allowUnsignedRequests,
    signingCertificates,
    enrollmentMode,
    approvedOrganizationIds,
    preauthorized,
    attributes,
    revision,
  } = item
  return {
    id,
    displayName,
    entityId,
    acsUrl,
    nameIdFormat,
    enabled,
    allowUnsignedRequests,
    signingCertificates: signingCertificates ?? [],
    enrollmentMode,
    approvedOrganizationIds,
    preauthorized,
    attributes: attributes ?? [],
    revision,
  }
}

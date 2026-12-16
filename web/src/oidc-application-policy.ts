export const renewalLabels = {
  disabled: "不允许续期",
  session: "仅在本次登录有效期内续期",
  offline: "经授权后允许离线续期",
}

export function renewalMode(policy: {
  refresh?: unknown
  sessionRefresh?: unknown
}) {
  if (policy.sessionRefresh === true) return "session"
  return policy.refresh === true ? "offline" : "disabled"
}

function exactApplicationURL(value: string) {
  const authority = /^https?:\/\/([^/?#]+)/.exec(value)?.[1]
  if (!authority || authority.includes("@") || /[\s*#\\]/.test(value)) return
  const url = URL.parse(value)
  if (url && url.port !== "0") return { url, authority }
}

export function isExactApplicationURL(
  value: string,
  allowLoopbackHttp: boolean
) {
  const parsed = exactApplicationURL(value)
  return (
    !!parsed &&
    (parsed.url.protocol === "https:" ||
      (allowLoopbackHttp && /^127\.0\.0\.1(?::\d+)?$/.test(parsed.authority)))
  )
}

const localhostName = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*localhost$/i

export function isLoginRedirectAllowed(
  value: string,
  registered: readonly string[],
  allowLoopbackHttpRegistration: boolean
) {
  if (registered.includes(value)) return true
  const parsed = exactApplicationURL(value)
  if (!parsed) return false
  if (parsed.url.protocol === "https:") return true
  if (!allowLoopbackHttpRegistration) return false
  const host = parsed.authority.replace(/:\d+$/, "")
  return (
    host === "[::1]" ||
    (host.length <= 253 && localhostName.test(host)) ||
    (/^127(?:\.\d+){3}$/.test(host) && host === parsed.url.hostname)
  )
}

export function evidencePolicyError(
  scope: string,
  audience: string,
  allowLoopbackHttp: boolean
) {
  if (!scope && !audience) return ""
  if (!scope || !audience) return "请同时填写身份凭据范围和接收方，或同时留空。"
  if (
    [
      "openid",
      "profile",
      "email",
      "phone",
      "address",
      "offline_access",
      "organization.read",
      "groups",
      "memberid.organization",
    ].includes(scope)
  )
    return "该范围名已保留，请填写其他自定义范围名。"
  if (!/^[a-z][a-z0-9.:_-]{0,127}$/.test(scope))
    return "自定义范围名须以小写字母开头，最多 128 个字符，可包含小写字母、数字、点号、冒号、下划线和连字符。"
  if (
    !isExactApplicationURL(audience, allowLoopbackHttp) ||
    audience.includes("?")
  )
    return "请填写接收身份凭据的资源 URL，使用完整的 HTTPS 地址，不含查询参数、片段、用户信息或通配符。"
  return ""
}

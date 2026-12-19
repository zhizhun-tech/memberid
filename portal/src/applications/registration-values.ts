import type { Models } from "./transport.ts"

export function registrationError(
  input: Models["OIDCRegistration"],
  rules: Models["OIDCApplicationList"],
  existing: string[] = []
) {
  const redirects = input.redirectUris ?? []
  function allowed(value: string, login = false) {
    if (login && existing.includes(value)) return true
    const url = URL.parse(value)
    if (
      !url ||
      !/^https?:\/\/[^/?#]+/.test(value) ||
      /[\s*#\\]/.test(value) ||
      url.username ||
      url.password ||
      url.port === "0"
    )
      return false
    if (url.protocol === "https:") return true
    if (!login) return rules.allowLoopbackHttpForOtherUrls && url.hostname === "127.0.0.1"
    return (
      rules.allowLoopbackHttpRegistration &&
      (url.hostname === "[::1]" ||
        (url.hostname.startsWith("127.") && /^127\.\d+\.\d+\.\d+$/.test(url.hostname)) ||
        /(^|\.)localhost$/.test(url.hostname))
    )
  }
  if (!input.displayName) return "请填写应用名称"
  if (!redirects.length && !input.clientCredentials) return "请填写登录回调地址或启用客户端凭据"
  if (
    !redirects.length &&
    (input.refresh ||
      input.sessionRefresh ||
      input.grantIdleMinutes ||
      input.grantMaxAgeMinutes ||
      input.backchannelLogoutUri)
  )
    return "续期、时限或后通道登出需要登录回调地址"
  if (redirects.some((value) => !allowed(value, true))) return "请核对登录回调地址和允许的协议"
  if (
    [...(input.accountReturnUris ?? []), ...(input.postLogoutRedirectUris ?? [])].some(
      (value) => !allowed(value)
    )
  )
    return "请核对登出和账号返回地址"
  if (
    input.backchannelLogoutUri &&
    (!allowed(input.backchannelLogoutUri) || !input.backchannelLogoutUri.startsWith("https:"))
  )
    return "后通道登出需要完整的 HTTPS 地址"
  if (!!input.evidenceScope !== !!input.evidenceAudience) return "请同时填写凭据范围和接收方，或同时留空"
  if (
    input.evidenceScope &&
    (!/^[a-z][a-z0-9.:_-]{0,127}$/.test(input.evidenceScope) ||
      !allowed(input.evidenceAudience!) ||
      input.evidenceAudience!.includes("?"))
  )
    return "请核对凭据范围和接收方地址"
  return ""
}

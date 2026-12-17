import { RequestError } from "./request-error.ts"

const operations = new Map([
  ["applicationToken", "获取钉钉应用凭证"],
  ["employeeSearch", "搜索员工"],
  ["employeeDetail", "读取员工详情"],
  ["identityStatus", "核验身份和在职状态"],
  ["membershipLookup", "核验员工身份"],
])

export function directoryErrorMessage(
  error: unknown,
  fallback: string
): string {
  if (!(error instanceof RequestError)) return fallback
  const operation = operations.get(error.operation ?? "") ?? "访问钉钉通讯录"
  switch (error.code) {
    case "directory_permission_denied":
      return `钉钉应用缺少${operation}的权限，请检查所选应用的通讯录权限。`
    case "provider_rate_limited":
      return `${operation}时触发钉钉限流，请稍后重试。`
    case "provider_unavailable":
      return `${operation}失败，请稍后重试。`
    case "provider_authorization_revoked":
      return "钉钉应用授权已失效，请联系身份源管理员重新授权。"
    case "forbidden":
      return "MemberID 拒绝了此操作，请检查管理权限和组织、身份源或成员状态。"
    case "directory_identity_unverified":
      return "无法确认员工身份或在职状态，请检查通讯录范围和权限。"
    case "conflict":
      return "员工或身份源状态已变化，请重新查询并核对员工。"
    case "sign_in_required":
    case "invalid_csrf":
      return error.message
    default:
      return fallback
  }
}

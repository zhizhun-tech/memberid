import { RequestError } from "./request-error.ts"

export type AdministratorStatus = {
  available: number
  warnings: string[]
  recovery: "platform_administrator" | "installation_operator"
}

export type AdministratorImpact = {
  confirmation: string
  affectedMembers: number
  managedMembers?: number
  losesOwnAccess: boolean
  losesLastAdministrator: boolean
  remainingAdministrators: number
  recovery: AdministratorStatus["recovery"]
}

export class ImpactRequired extends RequestError {
  readonly impact: AdministratorImpact
  constructor(impact: AdministratorImpact) {
    super(409, "请重新核对操作影响。", "administrator_impact_required")
    this.impact = impact
  }
}

export function impactHeader(
  impact?: AdministratorImpact
): Record<string, string> {
  return impact ? { "MemberID-Confirm-Impact": impact.confirmation } : {}
}

function recoveryText(route: AdministratorStatus["recovery"]) {
  return route === "installation_operator"
    ? "可由安装运维人员通过本地命令行恢复平台管理权限。"
    : "可由平台管理员任命组织管理员。"
}

export function describeImpact(impact: AdministratorImpact) {
  const role =
    impact.recovery === "installation_operator" ? "平台管理员" : "组织管理员"
  return [
    `影响 ${impact.affectedMembers} 名成员。`,
    impact.losesOwnAccess
      ? "你将失去当前管理会话的访问权限。"
      : "你的管理访问不受影响。",
    impact.losesLastAdministrator
      ? `最后一名可用的${role}将失去管理访问权限。`
      : `操作后有 ${impact.remainingAdministrators} 名可用的${role}。`,
    recoveryText(impact.recovery),
  ].join("")
}

export function administratorWarnings(status?: AdministratorStatus) {
  if (!status) return ""
  const labels: Record<string, string> = {
    no_administrator:
      (status.recovery === "installation_operator"
        ? "没有可用的平台管理员。"
        : "没有可用的组织管理员。") + recoveryText(status.recovery),
    one_platform_administrator: "仅一名可用的平台管理员。",
    shared_provider: "所有可用的平台管理员均依赖同一外部身份源。",
    no_local_password: "没有可通过本地密码独立登录的平台管理员。",
  }
  return status.warnings.map((code) => labels[code]).join("")
}

import { enrollmentModes } from "./saml-service-providers.ts"
import { routeURL } from "./routes.ts"
import { renewalLabels, renewalMode } from "./oidc-application-policy.ts"
import {
  selectionChanges,
  type Decision,
  type ScopeSelection,
} from "./api-decisions.ts"

function scopeAudience(selection?: ScopeSelection) {
  if (!selection) return "未批准"
  if (selection.mode === "all") return "全部符合条件的成员"
  return (
    [
      ...selection.memberIds.map((id) => "成员 " + id),
      ...selection.groupIds.map((id) => "组 " + id),
    ].join("、") || "无人"
  )
}

export type ManagementEvent = {
  id: number
  actor: string
  organizationId: string
  memberId: string
  groupId?: string
  action: string
  links: {
    organizationId?: string
    memberId?: string
    applicationId?: string
    providerId?: string
  }
  changes: Record<string, unknown>
  previous?: Record<string, unknown>
  snapshot?: {
    actorName?: string
    organizationName?: string
    targetName?: string
  }
  createdAt: string
}

// Recorded identifiers belong to the evidence, including after a cutover.
function historyTarget({ action, memberId, groupId, links }: ManagementEvent) {
  const { organizationId: org, applicationId, providerId } = links
  if (!org) return
  if (action.startsWith("group."))
    return groupId
      ? routeURL({ view: "events", org, group: groupId })
      : routeURL({ view: "groups", org })
  if (
    action.startsWith("oauth.resource.") ||
    action.startsWith("oauth.access.")
  )
    return routeURL({ view: "api-resources", org })
  if (action.startsWith("oidc.application.")) {
    if (!applicationId) return
    return routeURL({
      view: "oidc-applications",
      org,
      used:
        action === "oidc.application.enablement.update" ||
        action === "oidc.application.signInPolicy.update" ||
        action.startsWith("oidc.application.admission.") ||
        action.startsWith("oidc.application.groupVisibility.") ||
        action === "oidc.application.authentication.update",
    })
  }
  if (action.startsWith("saml.serviceProvider.")) {
    if (!applicationId) return
    return routeURL({
      org,
      view: "saml-service-providers",
      ...(action === "saml.serviceProvider.enablement.update" ||
      action.startsWith("saml.serviceProvider.admission.") ||
      action === "saml.serviceProvider.authentication.update"
        ? { join: applicationId }
        : { serviceProvider: applicationId }),
    })
  }
  if (action === "provider.delete" || action === "provider.configure") {
    if (action === "provider.configure" && !providerId) return
    return routeURL({ org, view: "providers", provider: providerId })
  }
  if (!memberId) return routeURL({ org })
  if (links.memberId)
    return routeURL({ org, view: "members", member: links.memberId })
}

export function describeEvent(event: ManagementEvent) {
  const { action, changes, previous = {}, snapshot = {} } = event
  const operations: string[] = []
  const differences: string[] = []
  const field = (
    key: string,
    label: string,
    render: (value: unknown) => string | undefined
  ) => {
    const after = render(changes[key])
    if (after === undefined || changes[key] === previous[key]) return
    operations.push(label)
    const before = render(previous[key])
    differences.push(before === undefined ? after : `${before} → ${after}`)
  }
  const name = (value: unknown) =>
    typeof value === "string" ? value : undefined
  const enabled = (value: unknown) =>
    typeof value === "boolean" ? (value ? "启用" : "停用") : undefined
  let label = action
  switch (action) {
    case "group.create":
    case "group.update":
    case "group.member.add":
    case "group.member.remove":
    case "group.delete":
      label = {
        "group.create": "创建成员组",
        "group.update": "编辑成员组",
        "group.member.add": "添加组内成员",
        "group.member.remove": "移出组内成员",
        "group.delete": "删除成员组",
      }[action]
      if (changes.transfer && action.startsWith("group.member."))
        label =
          action === "group.member.add" ? "调动加入成员组" : "调动移出成员组"
      if (typeof changes.id === "string")
        differences.push(`成员组 ID ${changes.id}`)
      if (event.memberId) differences.push(`成员 ID ${event.memberId}`)
      if (action === "group.update") {
        field("displayName", "重命名成员组", name)
        field("description", "修改成员组描述", (value) =>
          typeof value === "string" ? value || "未设置" : undefined
        )
      }
      if (action === "group.delete" && typeof changes.memberCount === "number")
        differences.push(`移除 ${changes.memberCount} 条组内成员关系`)
      break
    case "database.initialize":
      label = "初始化数据库"
      if (typeof changes.schemaVersion === "number")
        differences.push(`数据库版本 ${changes.schemaVersion}`)
      if (typeof changes.rootProvisioned === "boolean")
        differences.push(
          changes.rootProvisioned ? "已创建初始管理员" : "未创建初始管理员"
        )
      break
    case "organization.create":
      label = "创建组织"
      break
    case "applicationIdentity.administrator":
      label = changes.assigned ? "授予应用管理角色" : "撤销应用管理角色"
      if (typeof changes.id === "string") differences.push(changes.id)
      break
    case "organization.enroll":
      label = "登记组织及首位成员"
      break
    case "applicationIdentity.directoryProvisioning":
      label = changes.directoryProvisioning
        ? "授予应用钉钉建档权限"
        : "撤销应用钉钉建档权限"
      break
    case "applicationIdentity.enrollmentRead":
      label = changes.enrollmentRead
        ? "授予应用接入组织只读权限"
        : "撤销应用接入组织只读权限"
      if (typeof changes.clientId === "string")
        differences.push(changes.clientId)
      break
    case "applicationIdentity.groupDirectoryRead":
      label = changes.groupDirectoryRead
        ? "授予应用组目录只读权限"
        : "撤销应用组目录只读权限"
      if (typeof changes.clientId === "string")
        differences.push(changes.clientId)
      break
    case "applicationIdentity.memberDirectoryRead":
      label = changes.memberDirectoryRead
        ? "授予应用成员目录只读权限"
        : "撤销应用成员目录只读权限"
      if (typeof changes.clientId === "string")
        differences.push(changes.clientId)
      break
    case "member.departure":
    case "member.rehire":
    case "member.lifecycle.assign":
    case "member.lifecycle.detach":
    case "member.lifecycle.correct":
    case "member.lifecycle.rehire":
      label = {
        "member.departure": "确认离职并撤销访问",
        "member.rehire": "自动解除离职限制",
        "member.lifecycle.assign": "更改权威身份源",
        "member.lifecycle.detach": "删除权威身份源并封禁成员",
        "member.lifecycle.correct": "纠正离职记录",
        "member.lifecycle.rehire": "确认复职",
      }[action]
      if (changes.authority)
        field("authority", "权威身份源", (v) =>
          v === "local" ? "MemberID 自管" : name(v)
        )
      if (Array.isArray(changes.groupIds))
        differences.push("成员组 " + changes.groupIds.length + " 个")
      if (Array.isArray(changes.clientIds))
        differences.push("直接准入 " + changes.clientIds.length + " 项")
      if (Array.isArray(changes.apiScopes)) {
        const verb = action === "member.departure" ? "撤销" : "恢复"
        for (const scope of changes.apiScopes) {
          differences.push(
            `${verb} API 申请资格 · ${scope.clientId} → ${scope.resourceId}/${scope.scope}`
          )
        }
      }
      if (changes.skippedApiScopes)
        differences.push(`API 申请资格已失效 ${changes.skippedApiScopes} 项`)
      if (changes.unselectedApiScopes)
        differences.push(`API 申请资格未恢复 ${changes.unselectedApiScopes} 项`)
      if (changes.administrator === true) differences.push("已撤销管理员角色")
      break
    case "member.directoryProvision":
      label = "从钉钉通讯录创建成员"
      break
    case "member.create":
      label = "创建成员"
      break
    case "organization.slug.create":
    case "organization.slug.update":
      label = action.endsWith(".create") ? "设置组织登录名" : "修改组织登录名"
      field("slug", "组织登录名", name)
      break
    case "organization.update":
      label = "更新组织"
      field("allowSelfServiceUsername", "允许成员首次自行设置登录名", enabled)
      // Entries written before schema 54 retain their original keys.
      field("displayName" in changes ? "displayName" : "name", "重命名", name)
      field(
        "status",
        changes.status === "enabled" ? "启用组织" : "停用组织",
        (value) =>
          value === "enabled"
            ? "启用"
            : value === "disabled"
              ? "停用"
              : undefined
      )
      break
    case "member.update":
      label = "更新成员"
      field("displayName", "重命名", name)
      field(
        "manualBlocked",
        changes.manualBlocked ? "封禁" : "解除封禁",
        (value) =>
          typeof value === "boolean" ? (value ? "封禁" : "未封禁") : undefined
      )
      break
    case "password.create":
      label = "创建密码凭据"
      break
    case "member.email.update":
      label = "更新受管邮箱"
      field("address", "修改邮箱", (value) =>
        typeof value === "string" ? value || "未设置" : undefined
      )
      break
    case "password.reset":
      label = "重置密码"
      break
    case "member.username.create":
      label = "设置登录用户名"
      break
    case "password.username.update":
      label = "修改登录用户名"
      break
    case "administrator.update":
      label = "变更管理角色"
      field(
        "enabled",
        changes.enabled ? "授予管理角色" : "撤销管理角色",
        (value) =>
          typeof value === "boolean"
            ? value
              ? "有管理角色"
              : "无管理角色"
            : undefined
      )
      break
    case "dingtalk.admission":
      label = "更新钉钉准入"
      field(
        "enabled",
        changes.enabled ? "设置钉钉准入" : "取消钉钉准入",
        (value) =>
          typeof value === "boolean" ? (value ? "已设置" : "未设置") : undefined
      )
      break
    case "binding.create":
      label = "添加身份验证绑定"
      break
    case "binding.revoke":
      label = "撤销绑定"
      break
    case "oidc.application.publication.update":
      label = changes.enabled ? "开放跨组织使用" : "恢复仅归属组织使用"
      break
    case "oidc.applications.default.update":
      label = "修改已接入外部应用的默认登录策略"
      field("allowEnrolledExternal", label, (value) =>
        typeof value === "boolean"
          ? value
            ? "允许使用"
            : "阻止使用"
          : undefined
      )
      break
    case "saml.serviceProvider.authentication.update":
    case "oidc.application.authentication.update":
      label = "修改应用登录方式"
      break
    case "oidc.application.groupVisibility.groupRemoved":
      label = "从应用可见范围移除已删除的成员组"
      differences.push("成员组 ID " + changes.groupId)
      break
    case "saml.serviceProvider.admission.groupRemoved":
    case "oidc.application.admission.groupRemoved":
      label = "移除已删除的准入成员组"
      differences.push(`成员组 ID ${changes.groupId}`)
      break
    case "oidc.application.groupVisibility.update":
    case "saml.serviceProvider.admission.update":
    case "oidc.application.admission.update":
      label =
        action === "oidc.application.groupVisibility.update"
          ? "修改应用可见成员组"
          : "修改应用登录成员范围"
      field("mode", label, (value) =>
        value === "all"
          ? "所有符合条件的成员"
          : value === "selected"
            ? "所选成员"
            : undefined
      )
      for (const key of ["memberIds", "groupIds"]) {
        const oldIds = previous[key],
          newIds = changes[key]
        if (!Array.isArray(oldIds) || !Array.isArray(newIds)) continue
        const kind = key === "memberIds" ? "成员" : "成员组"
        for (const id of oldIds)
          if (!newIds.includes(id)) differences.push(`移除${kind} ${id}`)
        for (const id of newIds)
          if (!oldIds.includes(id)) differences.push(`添加${kind} ${id}`)
      }
      break
    case "oidc.application.signInPolicy.update":
      label = "修改本组织应用登录策略"
      field("policy", label, (value) =>
        value === "inherit"
          ? "使用默认策略"
          : value === "allow"
            ? "允许使用"
            : value === "block"
              ? "阻止使用"
              : undefined
      )
      break
    case "saml.serviceProvider.enablement.update":
    case "oidc.application.enablement.update":
      label = changes.enabled ? "本组织启用应用" : "本组织停止使用应用"
      break
    case "oauth.access.groupRemoved":
      label = "从 API 权限名单移除成员组"
      differences.push(String(changes.clientId), "组 " + changes.groupId)
      for (const s of changes.apiScopes as {
        resourceId: string
        scope: string
        losingMembers: number
      }[]) {
        differences.push(
          `${s.resourceId} · ${s.scope} · ${s.losingMembers} 人失去最后一条授权途径`
        )
      }
      break
    case "oauth.access.selection":
    case "oauth.access.approve":
    case "oauth.access.narrow":
    case "oauth.access.withdraw": {
      label = action.endsWith(".approve")
        ? "批准 API 授权"
        : action.endsWith(".narrow")
          ? "缩小 API 授权"
          : action.endsWith(".selection")
            ? "调整 API 成员范围"
            : "撤回 API 授权"
      const decision = changes.decision as Decision
      differences.push(String(changes.clientId), String(changes.resourceUri))
      differences.push(
        decision.authority === "resource"
          ? "资源方"
          : decision.authority === "client"
            ? "应用方"
            : "使用方"
      )
      if (decision.scopes.length) differences.push(decision.scopes.join("、"))
      if (decision.preauthorized) differences.push("在线访问免个人确认")
      const prior = previous.decision as Decision | undefined
      for (const { scope, before, after } of selectionChanges(
        prior?.selections,
        decision.selections
      )) {
        differences.push(
          `${scope} · ${scopeAudience(before)} → ${scopeAudience(after)}`
        )
      }
      break
    }
    case "oauth.access.delegation.propose":
    case "oauth.access.delegation.approve":
    case "oauth.access.delegation.withdraw":
      label = action.endsWith(".approve")
        ? "批准 API 委托"
        : action.endsWith(".withdraw")
          ? "撤回 API 委托"
          : "发起 API 委托"
      differences.push(String(changes.delegationId), String(changes.consumerId))
      break
    case "oauth.resource.verifier.issue":
    case "oauth.resource.verifier.update":
    case "oauth.resource.verifier.stage":
    case "oauth.resource.verifier.finish":
    case "oauth.resource.verifier.cancel":
    case "oauth.resource.verifier.revokeCredential":
    case "oauth.resource.verifier.revoke":
      label = {
        "oauth.resource.verifier.issue": "签发令牌查询凭据",
        "oauth.resource.verifier.update": "修改令牌验证器",
        "oauth.resource.verifier.stage": "分阶段轮换查询凭据",
        "oauth.resource.verifier.finish": "提前结束凭据轮换",
        "oauth.resource.verifier.cancel": "取消凭据轮换",
        "oauth.resource.verifier.revokeCredential": "撤销单个查询凭据",
        "oauth.resource.verifier.revoke": "撤销令牌验证器",
      }[action]
      if (changes.verifierId) {
        differences.push(String(changes.verifierId))
        if (changes.allOrganizations)
          differences.push("所有当前及未来授权的组织")
        else if (Array.isArray(changes.organizationIds))
          differences.push(changes.organizationIds.join("、"))
        if (
          changes.previousCredentialId &&
          changes.previousCredentialId !== changes.credentialId
        )
          differences.push("原凭据 " + String(changes.previousCredentialId))
        if (changes.credentialId)
          differences.push("凭据 " + String(changes.credentialId))
        if (
          changes.previousRetiringCredentialId &&
          changes.previousRetiringCredentialId !== changes.credentialId
        )
          differences.push(
            "旧凭据 " + String(changes.previousRetiringCredentialId)
          )
        if (changes.revokedCredentialId)
          differences.push("撤销 " + String(changes.revokedCredentialId))
        if (typeof changes.retireAt === "string")
          differences.push(
            "旧凭据到期 " + new Date(changes.retireAt).toLocaleString("zh-CN")
          )
      } else differences.push(String(changes.consumerId))
      break
    case "oauth.resource.create":
    case "oauth.resource.update":
    case "oauth.resource.status.update":
      label = action.endsWith(".create")
        ? "登记 API 资源"
        : action.endsWith(".status.update")
          ? changes.enabled
            ? "启用 API 资源"
            : "停用 API 资源"
          : "编辑 API 资源"
      if (typeof changes.resourceUri === "string")
        differences.push(changes.resourceUri)
      if (Array.isArray(changes.scopes))
        differences.push(changes.scopes.map((scope) => scope.name).join("、"))
      if (changes.accessImpact === "preserved") differences.push("保留已有权限")
      if (changes.accessImpact === "disabled")
        differences.push("授权、委托和查询凭据失效")
      if (changes.accessImpact === "freshApprovalRequired")
        differences.push("需要重新批准")
      if (Array.isArray(changes.removedScopes))
        differences.push(
          `移除权限 ${changes.removedScopes.join("、")}，相关授权和委托失效`
        )
      break
    case "oidc.application.create":
      label = "添加 OIDC 应用"
      if (renewalMode(changes) !== "disabled")
        differences.push(renewalLabels[renewalMode(changes)])
      if (typeof changes.grantIdleMinutes === "number")
        differences.push(`授权空闲时限 ${changes.grantIdleMinutes} 分钟`)
      if (typeof changes.grantMaxAgeMinutes === "number")
        differences.push(`授权最长时限 ${changes.grantMaxAgeMinutes} 分钟`)
      break
    case "oidc.application.update": {
      const oldMode = renewalMode(previous)
      const newMode = renewalMode(changes)
      if (oldMode !== newMode) {
        operations.push("令牌续期")
        differences.push(
          `${renewalLabels[oldMode]} → ${renewalLabels[newMode]}`
        )
      }
      const minutes = (value: unknown) =>
        typeof value === "number" ? `${value} 分钟` : "默认"
      field("grantIdleMinutes", "授权空闲时限", minutes)
      field("grantMaxAgeMinutes", "授权最长时限", minutes)
      label = "编辑 OIDC 应用"
      field("allowOrganizationScope", "更新登录组织 ID 读取权限", enabled)
      field("preauthorized", "更新授权确认策略", (value) =>
        typeof value === "boolean"
          ? value
            ? "跳过确认"
            : "用户确认"
          : undefined
      )
      if (
        JSON.stringify(changes.accountReturnUris) !==
        JSON.stringify(previous.accountReturnUris)
      )
        operations.push("更新账号绑定返回地址")
      break
    }
    case "oidc.application.status.update":
      label = changes.enabled ? "启用 OIDC 应用" : "停用 OIDC 应用"
      field("enabled", label, enabled)
      break
    case "oidc.application.credential.rotate":
      label = "轮换 OIDC 应用密钥"
      break
    case "saml.nameId.allocate":
      label = "预分配 SAML NameID"
      differences.push(
        "应用 " + (name(changes.displayName) || changes.serviceProviderId)
      )
      break
    case "saml.nameId.provision":
      label = "预设 SAML NameID"
      break
    case "saml.serviceProvider.usernameTemplate.withdraw":
      label = "组织退出，清除用户名映射"
      break
    case "saml.serviceProvider.configure":
      label =
        changes.retired === true
          ? "退役 SAML 应用"
          : changes.revision === 1
            ? "添加 SAML 应用"
            : "配置 SAML 应用"
      if (changes.retired === true || changes.revision === 1) break
      field("displayName", "重命名 SAML 应用", name)
      if (changes.enrollmentMode) {
        field(
          "enrollmentMode",
          "更新使用范围",
          (value) => enrollmentModes[value as keyof typeof enrollmentModes]
        )
        const before = Array.isArray(previous.approvedOrganizationIds)
          ? previous.approvedOrganizationIds
          : []
        const after = Array.isArray(changes.approvedOrganizationIds)
          ? changes.approvedOrganizationIds
          : []
        for (const id of after)
          if (!before.includes(id)) differences.push("批准组织 " + id)
        for (const id of before)
          if (!after.includes(id)) differences.push("移除组织 " + id)
      } else if (Boolean(changes.published) !== Boolean(previous.published))
        operations.push(
          changes.published ? "开放跨组织使用" : "恢复仅归属组织使用"
        )
      field("acsUrl", "更新 ACS", name)
      field("nameIdFormat", "更新 NameID 格式", name)
      field(
        "enabled",
        changes.enabled ? "启用 SAML 应用" : "停用 SAML 应用",
        enabled
      )
      field("allowMissingUsername", "更新用户名要求", (value) =>
        typeof value === "boolean" ? (value ? "可选" : "必需") : undefined
      )
      field("allowUnsignedRequests", "更新请求签名策略", (value) =>
        typeof value === "boolean"
          ? value
            ? "允许未签名"
            : "必须签名"
          : undefined
      )
      field("preauthorized", "更新授权确认策略", (value) =>
        typeof value === "boolean"
          ? value
            ? "跳过确认"
            : "用户确认"
          : undefined
      )
      for (const [key, text] of [
        ["signingCertificates", "更新 SP 签名证书"],
        ["attributes", "更新属性授权"],
        ["usernameTemplates", "更新用户名映射"],
      ]) {
        if (JSON.stringify(changes[key]) !== JSON.stringify(previous[key]))
          operations.push(text)
      }
      break
    case "provider.delete":
      label = "永久删除身份源"
      break
    case "provider.configure":
      label = changes.created === true ? "添加登录" : "配置登录"
      if (changes.created === true) {
        const state = enabled(changes.enabled)
        if (state) differences.push(state)
        if (changes.autoCreateMembers === true)
          differences.push("首次登录时自动创建成员")
        break
      }
      field(
        "usernameSource",
        "新成员用户名来源",
        (value) =>
          ({
            none: "不自动分配",
            jobNumber: "工号",
            email: "员工邮箱前缀",
            enterpriseEmail: "企业邮箱前缀",
          })[String(value)]
      )
      field("rejectMissingUsername", "无法分配用户名时拒绝创建成员", enabled)
      field("autoCreateMembers", "首次登录时自动创建成员", enabled)
      field("autoReactivateMembers", "复职核实后自动解除离职限制", enabled)
      field("displayName", "重命名", name)
      field("enabled", changes.enabled ? "启用登录" : "停用登录", enabled)
      field("authorizationStatus", "更新授权", (value) =>
        value === "active"
          ? "已授权"
          : value === "revoked"
            ? "已撤权"
            : undefined
      )
      if (changes.credentialsUpdated === true) {
        operations.push("更新凭据")
        differences.push("凭据已更新")
      }
      break
  }
  const provider =
    action === "provider.configure" || action === "provider.delete"
  const oidc = action.startsWith("oidc.application.")
  const saml = action.startsWith("saml.serviceProvider.")
  const providerId =
    provider && typeof changes.providerId === "string"
      ? changes.providerId
      : undefined
  const recordedName =
    action === "organization.create" || action === "organization.update"
      ? name(changes.displayName ?? changes.name)
      : action === "member.create" ||
          action === "member.update" ||
          action.startsWith("group.") ||
          provider ||
          saml ||
          oidc
        ? name(changes.displayName)
        : undefined
  return {
    action: operations.join("、") || label,
    changes: differences,
    actorName:
      action === "saml.serviceProvider.usernameTemplate.withdraw"
        ? event.actor
        : event.actor === "employment"
          ? "在职状态核验"
          : event.actor === "installation-operator"
            ? "安装运维"
            : event.actor === "installation-manager"
              ? "私有管理 API 调用方"
              : snapshot.actorName || "姓名未记录",
    organizationName: snapshot.organizationName || "组织名称未记录",
    targetName: snapshot.targetName || recordedName || "名称未记录",
    organizationURL: event.links.organizationId
      ? routeURL({ org: event.links.organizationId })
      : undefined,
    targetURL: historyTarget(event),
    providerId,
  }
}

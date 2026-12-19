import assert from "node:assert/strict"
import { test } from "node:test"
import {
  describeEvent,
  type ManagementEvent,
} from "../src/operation-history.ts"

const event: ManagementEvent = {
  id: 1,
  actor: "mbr_admin",
  links: { organizationId: "org_example", memberId: "mbr_example" },
  organizationId: "org_example",
  memberId: "mbr_example",
  action: "member.update",
  changes: {},
  createdAt: "2026-11-15T09:39:02Z",
  snapshot: {
    actorName: "陈予",
    organizationName: "星河团队",
    targetName: "林晓",
  },
}

test("verifier history identifies both generations and emergency revocation", () => {
  const changes = {
    verifierId: "reports",
    previousCredentialId: "first",
    credentialId: "second",
    retireAt: "2026-12-01T10:00:00Z",
  }
  const stage = describeEvent({ ...event, action: "oauth.resource.verifier.stage", changes })
  assert.equal(stage.action, "分阶段轮换查询凭据")
  for (const id of ["reports", "原凭据 first", "凭据 second"])
    assert.ok(stage.changes.includes(id))
  assert.ok(stage.changes.some((v) => v.startsWith("旧凭据到期 ")))
  const revoke = describeEvent({
    ...event,
    action: "oauth.resource.verifier.revokeCredential",
    changes: { verifierId: "reports", revokedCredentialId: "second" },
  })
  assert.equal(revoke.action, "撤销单个查询凭据")
  assert.ok(revoke.changes.includes("撤销 second"))
})

test("OIDC history distinguishes session, offline and disabled renewal", () => {
  const change = { ...event, action: "oidc.application.update" }
  const session = { sessionRefresh: true, refresh: false }
  const view = describeEvent({ ...change, previous: { refresh: true }, changes: session })
  assert.equal(view.action, "令牌续期")
  assert.deepEqual(view.changes, ["经授权后允许离线续期 → 仅在本次登录有效期内续期"])
  assert.deepEqual(describeEvent({ ...change, previous: session }).changes, [
    "仅在本次登录有效期内续期 → 不允许续期",
  ])
})

test("OIDC history shows a grant limit edit and a reset to issuer policy", () => {
  const view = describeEvent({
    ...event,
    action: "oidc.application.update",
    previous: { grantIdleMinutes: 240, grantMaxAgeMinutes: 1440 },
    changes: { grantIdleMinutes: 60 },
  })
  assert.equal(view.action, "授权空闲时限、授权最长时限")
  assert.deepEqual(view.changes, ["240 分钟 → 60 分钟", "1440 分钟 → 默认"])
})

test("OIDC and SAML admission history distinguishes direct and group paths", () => {
  for (const action of [
    "oidc.application.admission.update",
    "saml.serviceProvider.admission.update",
  ]) {
    const view = describeEvent({
      ...event,
      action,
      previous: { mode: "selected", memberIds: ["m"], groupIds: ["one"] },
      changes: { mode: "selected", memberIds: [], groupIds: ["one", "two"] },
    })
    assert.equal(view.action, "修改应用登录成员范围")
    assert.deepEqual(view.changes, ["移除成员 m", "添加成员组 two"])
  }
})

test("visibility changes are distinct from admission", () => {
  const view = describeEvent({
    ...event,
    action: "oidc.application.groupVisibility.update",
    previous: { groupIds: ["old"] },
    changes: { groupIds: ["current"] },
  })
  assert.equal(view.action, "修改应用可见成员组")
  assert.deepEqual(view.changes, ["移除成员组 old", "添加成员组 current"])
})

test("group history distinguishes namesakes and retains links after deletion", () => {
  const group = {
    ...event,
    snapshot: { targetName: "On call" },
    changes: { id: "group_a", memberCount: 1 },
  }
  const added = describeEvent({ ...group, action: "group.member.add" })
  assert.equal(added.action, "添加组内成员")
  assert.deepEqual(added.changes, ["成员组 ID group_a", "成员 ID mbr_example"])
  const deleted = describeEvent({
    ...group,
    action: "group.delete",
    memberId: "",
  })
  assert.equal(deleted.targetName, "On call")
  assert.equal(deleted.targetURL, "/organizations/org_example/groups")
  const resolved = describeEvent({
    ...group,
    groupId: "group_a",
    action: "group.delete",
    memberId: "",
  })
  assert.equal(
    resolved.targetURL,
    "/organizations/org_example/events?groupId=group_a"
  )
  const moved = describeEvent({
    ...group,
    action: "group.member.remove",
    groupId: "group_a",
    changes: {
      ...group.changes,
      transfer: {
        add: [{ id: "group_b", revision: 1 }],
        remove: [{ id: "group_a", revision: 3 }],
      },
    },
  })
  assert.equal(moved.action, "调动移出成员组")
  assert.equal(moved.targetURL, resolved.targetURL)
  assert.equal(
    describeEvent({
      ...group,
      action: "group.member.add",
      changes: { displayName: "On call" },
    }).targetURL,
    "/organizations/org_example/groups"
  )
  assert.deepEqual(deleted.changes, [
    "成员组 ID group_a",
    "移除 1 条组内成员关系",
  ])
})

test("enrollment read events identify the application and grant change", () => {
  for (const enrollmentRead of [true, false]) {
    const view = describeEvent({
      ...event,
      action: "applicationIdentity.enrollmentRead",
      changes: { clientId: "example-catalog", enrollmentRead },
    })
    assert.equal(
      view.action,
      enrollmentRead ? "授予应用接入组织只读权限" : "撤销应用接入组织只读权限",
    )
    assert.deepEqual(view.changes, ["example-catalog"])
  }
})

test("group directory events identify the application and grant change", () => {
  for (const groupDirectoryRead of [true, false]) {
    const view = describeEvent({
      ...event,
      action: "applicationIdentity.groupDirectoryRead",
      changes: { clientId: "example-picker", groupDirectoryRead },
    })
    assert.equal(
      view.action,
      groupDirectoryRead ? "授予应用组目录只读权限" : "撤销应用组目录只读权限",
    )
    assert.deepEqual(view.changes, ["example-picker"])
  }
})

test("Member directory read events identify the application and grant change", () => {
  for (const memberDirectoryRead of [true, false]) {
    const view = describeEvent({
      ...event,
      action: "applicationIdentity.memberDirectoryRead",
      changes: { clientId: "example-picker", memberDirectoryRead },
    })
    assert.equal(
      view.action,
      memberDirectoryRead ? "授予应用成员目录只读权限" : "撤销应用成员目录只读权限",
    )
    assert.deepEqual(view.changes, ["example-picker"])
  }
})

test("organization renames retain the recorded names across the displayName migration", () => {
  for (const key of ["name", "displayName"]) {
    const view = describeEvent({
      ...event,
      action: "organization.update",
      changes: { [key]: "Example B" },
      previous: { [key]: "Example A" },
      snapshot: {},
    })
    assert.deepEqual(view.changes, ["Example A → Example B"])
    assert.equal(view.targetName, "Example B")
  }
})

test("API decisions identify the client, recipient and acting authority", () => {
  const view = describeEvent({
    ...event,
    action: "oauth.access.narrow",
    changes: {
      clientId: "example-web",
      resourceUri: "https://api.example.test/v1",
      decision: {
        authority: "consumer",
        scopes: ["read"],
        preauthorized: true,
      },
    },
  })
  assert.equal(view.action, "缩小 API 授权")
  assert.deepEqual(view.changes, [
    "example-web",
    "https://api.example.test/v1",
    "使用方",
    "read",
    "在线访问免个人确认",
  ])
  assert.equal(view.targetURL, "/organizations/org_example/api-resources")
})

test("API selection history distinguishes a closed list and group removal", () => {
  const closed = {
    scope: "read",
    mode: "selected",
    memberIds: [],
    groupIds: [],
  }
  const view = describeEvent({
    ...event,
    action: "oauth.access.selection",
    changes: {
      clientId: "web",
      resourceUri: "https://api.example.test",
      decision: {
        authority: "consumer",
        scopes: ["read"],
        selections: [closed],
      },
    },
    previous: {
      decision: { selections: [{ ...closed, groupIds: ["finance"] }] },
    },
  })
  assert.equal(view.action, "调整 API 成员范围")
  assert.equal(view.changes.at(-1), "read · 组 finance → 无人")
  const removed = describeEvent({
    ...event,
    action: "oauth.access.groupRemoved",
    changes: {
      clientId: "web",
      groupId: "finance",
      apiScopes: [{ resourceId: "reports", scope: "read", losingMembers: 2 }],
    },
  })
  assert.deepEqual(removed.changes, [
    "web",
    "组 finance",
    "reports · read · 2 人失去最后一条授权途径",
  ])
})

test("departure and correction name each affected API permission", () => {
  const apiScopes = [{ clientId: "web", resourceId: "reports", scope: "read" }]
  assert.deepEqual(
    describeEvent({
      ...event,
      action: "member.departure",
      changes: { apiScopes },
    }).changes,
    ["撤销 API 申请资格 · web → reports/read"]
  )
  assert.deepEqual(
    describeEvent({
      ...event,
      action: "member.lifecycle.correct",
      changes: { apiScopes, skippedApiScopes: 2, unselectedApiScopes: 1 },
    }).changes,
    [
      "恢复 API 申请资格 · web → reports/read",
      "API 申请资格已失效 2 项",
      "API 申请资格未恢复 1 项",
    ]
  )
})

test("API resource status identifies the owner and the exact recipient", () => {
  const view = describeEvent({
    ...event,
    action: "oauth.resource.status.update",
    changes: {
      enabled: false,
      resourceUri: "https://api.example.test/v1",
      scopes: [{ name: "read" }],
    },
  })
  assert.equal(view.action, "停用 API 资源")
  assert.equal(view.targetURL, "/organizations/org_example/api-resources")
  assert.deepEqual(view.changes, ["https://api.example.test/v1", "read"])
})

test("organization history distinguishes first username assignment policy from status", () => {
  const view = describeEvent({
    ...event,
    action: "organization.update",
    memberId: "",
    changes: { allowSelfServiceUsername: true },
    previous: { allowSelfServiceUsername: false },
  })
  assert.equal(view.action, "允许成员首次自行设置登录名")
  assert.deepEqual(view.changes, ["停用 → 启用"])
})

test("history links follow current targets without substituting old identifiers", () => {
  const links = { organizationId: "current-org", memberId: "current-member" }
  const view = describeEvent({ ...event, links })
  assert.equal(view.organizationURL, "/organizations/current-org")
  assert.equal(
    view.targetURL,
    "/organizations/current-org/members/current-member"
  )
  assert.equal(
    describeEvent({ ...event, links: {} }).organizationURL,
    undefined
  )
  assert.equal(
    describeEvent({ ...event, links: { organizationId: "current-org" } })
      .targetURL,
    undefined
  )
  const saml = {
    ...event,
    memberId: "",
    action: "saml.serviceProvider.configure",
    changes: { id: "old-app" },
  }
  assert.equal(describeEvent({ ...saml, links }).targetURL, undefined)
  assert.equal(
    describeEvent({
      ...saml,
      links: { ...links, applicationId: "current-app" },
    }).targetURL,
    "/organizations/current-org/saml-service-providers?serviceProviderId=current-app"
  )
  const provider = {
    ...event,
    memberId: "",
    action: "provider.configure",
    changes: { providerId: "old-provider" },
  }
  const result = describeEvent({
    ...provider,
    links: { ...links, providerId: "current-provider" },
  })
  assert.equal(
    result.targetURL,
    "/organizations/current-org/providers?providerId=current-provider"
  )
  assert.equal(result.providerId, "old-provider")
})

test("history uses recorded names and stable entity links", () => {
  const view = describeEvent(event)
  assert.equal(view.actorName, "陈予")
  assert.equal(view.organizationName, "星河团队")
  assert.equal(view.targetName, "林晓")
  assert.equal(view.targetURL, "/organizations/org_example/members/mbr_example")
  assert.equal(
    describeEvent({ ...event, actor: "installation-operator" }).actorName,
    "安装运维"
  )
  assert.equal(
    describeEvent({ ...event, actor: "installation-manager" }).actorName,
    "私有管理 API 调用方"
  )
})

test("combined updates retain each actual difference and ignore unchanged fields", () => {
  const view = describeEvent({
    ...event,
    changes: { displayName: "林晓 · 产品组", manualBlocked: true },
    previous: { displayName: "林晓", manualBlocked: false },
  })
  assert.equal(view.action, "重命名、封禁")
  assert.deepEqual(view.changes, ["林晓 → 林晓 · 产品组", "未封禁 → 封禁"])
  const unblock = describeEvent({
    ...event,
    changes: { displayName: "林晓", manualBlocked: false },
    previous: { displayName: "林晓", manualBlocked: true },
  })
  assert.equal(unblock.action, "解除封禁")
  // Removing the manual block does not establish eligibility or remove external blocks.
  assert.deepEqual(unblock.changes, ["封禁 → 未封禁"])
  assert.deepEqual(
    describeEvent({
      ...event,
      changes: { manualBlocked: false },
      previous: { manualBlocked: false },
    }).changes,
    []
  )
})

test("creation and incomplete historical records do not invent old values", () => {
  const creation = describeEvent({
    ...event,
    action: "member.create",
    changes: { displayName: "林晓" },
  })
  assert.equal(creation.action, "创建成员")
  assert.deepEqual(creation.changes, [])
  const legacy = describeEvent({
    ...event,
    snapshot: undefined,
    changes: { displayName: "旧记录中的姓名", manualBlocked: false },
  })
  assert.equal(legacy.actorName, "姓名未记录")
  assert.equal(legacy.targetName, "旧记录中的姓名")
  assert.deepEqual(legacy.changes, ["旧记录中的姓名", "未封禁"])
  assert.equal(
    describeEvent({ ...event, snapshot: undefined }).targetName,
    "名称未记录"
  )
})

test("provider changes identify the application and separate status from credentials", () => {
  const provider = {
    ...event,
    memberId: "",
    action: "provider.configure",
    links: { organizationId: "org_example", providerId: "source_1" },
    changes: {
      providerId: "source_1",
      created: false,
      displayName: "员工登录",
      enabled: true,
      credentialsUpdated: false,
      authorizationStatus: "active",
    },
    previous: {
      displayName: "员工登录",
      enabled: false,
      authorizationStatus: "active",
    },
  }
  const view = describeEvent(provider)
  assert.equal(view.action, "启用登录")
  assert.deepEqual(view.changes, ["停用 → 启用"])
  assert.equal(
    view.targetURL,
    "/organizations/org_example/providers?providerId=source_1"
  )
  const admission = describeEvent({
    ...provider,
    changes: { ...provider.changes, autoCreateMembers: false },
    previous: { ...provider.previous, enabled: true, autoCreateMembers: true },
  })
  assert.equal(admission.action, "首次登录时自动创建成员")
  assert.deepEqual(admission.changes, ["启用 → 停用"])
  const rotation = describeEvent({
    ...provider,
    changes: { ...provider.changes, credentialsUpdated: true },
    previous: { ...provider.previous, enabled: true },
  })
  assert.equal(rotation.action, "更新凭据")
  assert.deepEqual(rotation.changes, ["凭据已更新"])
  const creation = describeEvent({
    ...provider,
    changes: { ...provider.changes, created: true },
    previous: {},
  })
  assert.equal(creation.action, "添加登录")
  assert.deepEqual(creation.changes, ["启用"])
})

test("organization and assignment changes use specific actions", () => {
  for (const [action, changes, previous, label, difference] of [
    [
      "organization.update",
      { status: "disabled" },
      { status: "enabled" },
      "停用组织",
      "启用 → 停用",
    ],
    [
      "administrator.update",
      { enabled: true },
      { enabled: false },
      "授予管理角色",
      "无管理角色 → 有管理角色",
    ],
    [
      "dingtalk.admission",
      { enabled: false },
      { enabled: true },
      "取消钉钉准入",
      "已设置 → 未设置",
    ],
  ] as const) {
    const view = describeEvent({ ...event, action, changes, previous })
    assert.equal(view.action, label)
    assert.deepEqual(view.changes, [difference])
  }
})

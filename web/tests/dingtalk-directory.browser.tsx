import { SignInCheck } from "../src/SignInCheck"
import { GroupVisibility } from "../src/GroupVisibility"
import { createRoot } from "react-dom/client"
import { MemberDirectory } from "../src/MemberDirectory"
import { RequestError } from "../src/request-error"
import { Providers } from "../src/Providers"
import { AuthenticationPolicy } from "../src/AuthenticationPolicy"
import { MemberLifecycle, type Lifecycle } from "../src/MemberLifecycle"
import { APIAccess } from "../src/APIAccess"

const root = createRoot(document.getElementById("root")!)
const tick = () => new Promise<void>((done) => setTimeout(done, 10))
async function until(check: () => boolean, message: string) {
  for (let i = 0; i < 150; i++) {
    if (check()) return
    await tick()
  }
  throw new Error(message)
}
const button = (text: string) =>
  [...document.querySelectorAll("button")].find(
    (item) => item.textContent?.trim() === text
  )

async function exercise(count: number, canProvision = true) {
  const sources = ["First", "Second"].slice(0, count).map((id) => ({
    id,
    canProvision,
    type: id === "First" ? "feishu" : "dingtalk",
    displayName: "企业应用",
    clientId: "example-" + id,
  }))
  const calls: string[] = []
  let searchError: RequestError | undefined
  let showCandidate = false
  let refreshed = 0
  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    if (path.endsWith("/sources")) {
      calls.push("sources")
      return { items: sources } as T
    }
    if (path.endsWith("/search")) {
      const { providerId, query } = JSON.parse(String(init?.body))
      calls.push(`search ${providerId} ${query}`)
      if (searchError) throw searchError
      const employee = {
        displayName: "示例员工",
        title: "工程师",
        jobNumber: "101",
        employeeId: "employee-1",
        selection: "verified",
      }
      return { items: showCandidate ? [employee] : [] } as T
    }
    if (path.endsWith("/batch-evidence")) return { evidence: "sample" } as T
    if (path.endsWith("/batch-preview")) {
      if (!canProvision) throw new Error("preview without access")
      return {
        items: [{ index: 0, username: "example", confirmation: "reviewed" }],
      } as T
    }
    if (path.endsWith("/batch-confirm")) {
      const { providerId, selection } = JSON.parse(String(init?.body))
      calls.push(`provision ${providerId} ${selection}`)
      return { memberId: "member-1", created: count === 1 } as T
    }
    calls.push(path)
    throw new Error("Unexpected request")
  }
  root.render(
    <MemberDirectory
      key={count}
      org="example"
      csrf=""
      request={request}
      onProvisioned={() => {
        refreshed++
      }}
    />
  )
  await until(
    () => !!button("从通讯录添加") && !document.querySelector("[role=dialog]"),
    "dialog should start closed"
  )
  button("从通讯录添加")!.click()
  await until(
    () => calls.length > 0 && !document.body.textContent?.includes("正在加载…"),
    "sources must load before searching"
  )
  const input = document.querySelector<HTMLInputElement>("#dt-name")!
  const trigger = document.querySelector<HTMLButtonElement>("#dt-source")!
  if (count !== 1 && (!input.disabled || !button("查询")?.disabled))
    throw new Error("source selection required")
  if (!count) {
    if (
      !document.body.textContent?.includes("无可用身份源") ||
      calls.join() !== "sources"
    )
      throw new Error("expected empty state")
    return
  }
  if (count === 2) {
    trigger.click()
    await until(
      () => document.querySelectorAll("[role=option]").length === 2,
      "show both options"
    )
    const option = [
      ...document.querySelectorAll<HTMLElement>("[role=option]"),
    ].find((el) => el.textContent?.includes("example-Second"))!
    option.dispatchEvent(
      new PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" })
    )
    option.click()
  }
  const selected = sources.at(-1)!.id
  await until(
    () =>
      !input.disabled &&
      !!trigger.textContent?.includes(
        count === 2 ? "example-Second" : "企业应用"
      ),
    "select the intended source"
  )
  Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value"
  )!.set!.call(input, "Example")
  input.dispatchEvent(new Event("input", { bubbles: true }))
  await until(() => button("查询")?.disabled === false, "enable first search")
  button("查询")!.click()
  await until(
    () => !!document.body.textContent?.includes("未找到可见员工"),
    "first search should return a page"
  )
  if (calls.join() !== `sources,search ${selected} Example`)
    throw new Error("wrong source or duplicate requests")
  if (count === 2) {
    searchError = new RequestError(
      403,
      "private diagnostic",
      "directory_permission_denied",
      "employeeSearch",
      "search-reference"
    )
    button("查询")!.click()
    await until(
      () => !!button("重新查询"),
      "show permission guidance for employee search"
    )
    const status = document.querySelector("[role=status]")!.textContent ?? ""
    const link = document.querySelector<HTMLAnchorElement>(
      'a[href="https://open-dev.dingtalk.com/"]'
    )
    const code = document.querySelector<HTMLInputElement>(
      'input[aria-label="权限码"]'
    )
    if (
      !status.includes("企业应用") ||
      !status.includes("example-Second") ||
      status.includes("example-First") ||
      !status.includes("企业通讯录搜索权限") ||
      code?.value !== "qyapi_addresslist_search" ||
      !link ||
      link.target !== "_blank" ||
      !document.body.textContent?.includes("权限管理") ||
      !document.body.textContent?.includes("发布新版本") ||
      document.body.textContent?.includes("private diagnostic")
    )
      throw new Error(
        "expected the selected application, exact permission and trusted instructions"
      )
    let copied = ""
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (value: string) => {
          copied = value
        },
      },
    })
    document
      .querySelector<HTMLButtonElement>('button[aria-label="复制权限码"]')!
      .click()
    await until(
      () => copied === "qyapi_addresslist_search",
      "copy exact permission code"
    )
    document
      .querySelector<HTMLButtonElement>('button[aria-label="复制请求编号"]')!
      .click()
    await until(
      () => copied === "search-reference",
      "copy the request reference"
    )
    searchError = undefined
    button("重新查询")!.click()
    await until(
      () => !!document.body.textContent?.includes("未找到可见员工"),
      "retry search"
    )
    if (
      calls.join() !==
        "sources,search Second Example,search Second Example,search Second Example" ||
      input.value !== "Example" ||
      !trigger.textContent?.includes("example-Second") ||
      document.querySelector('input[aria-label="请求编号"]') ||
      document.querySelector('input[aria-label="权限码"]')
    )
      throw new Error(
        "retry must preserve the source and query and only search"
      )
  }
  if (count === 1) {
    for (const [status, code, operation, message] of [
      [
        403,
        "directory_permission_denied",
        "employeeDetail",
        "缺少读取员工详情的权限",
      ],
      [
        503,
        "provider_unavailable",
        "employeeSearch",
        "搜索员工失败，请稍后重试",
      ],
    ] as const) {
      searchError = new RequestError(
        status,
        "private diagnostic",
        code,
        operation,
        "failed-" + operation
      )
      button("查询")!.click()
      await until(
        () =>
          !!document
            .querySelector("[role=status]")
            ?.textContent?.includes(message),
        "show the cause and operation for a failed directory call"
      )
      if (
        document.querySelector<HTMLInputElement>('input[aria-label="请求编号"]')
          ?.value !==
        "failed-" + operation
      )
        throw new Error("missing reference for failed operation")
      if (document.body.textContent?.includes("未找到可见员工"))
        throw new Error("failed search displayed an empty result")
      if (
        document.querySelector('input[aria-label="权限码"]') ||
        document.querySelector('a[href="https://open-dev.dingtalk.com/"]')
      )
        throw new Error(
          "unrelated errors must not recommend changing search permissions"
        )
    }
  }
  showCandidate = true
  searchError = undefined
  const before = calls.length
  button("查询")!.click()
  await until(() => !!button("选择"), "display search results")
  if (!canProvision) {
    if (!button("选择")?.disabled || !button("预览")?.disabled)
      throw new Error("search-only caller can provision")
    return
  }
  button("选择")!.click()
  await until(() => button("预览")?.disabled === false, "can preview")
  button("预览")!.click()
  await until(
    () => button("确认添加")?.disabled === false,
    "enable confirmation"
  )
  const summary = document.body.textContent ?? ""
  if (
    !["示例员工", "工程师", "101", "employee-1"].every((field) =>
      summary.includes(field)
    ) ||
    calls.slice(before).join() !== `search ${selected} Example` ||
    refreshed
  )
    throw new Error(
      "selection must show distinguishing fields without adding a Member"
    )
  button("确认添加")!.click()
  await until(
    () =>
      !!document.querySelector(
        'a[href="/organizations/example/members/member-1"]'
      ),
    "link to the resolved Member"
  )
  const outcome = count === 1 ? "已添加新成员" : "已绑定现有成员"
  if (
    !document.body.textContent?.includes(outcome) ||
    document.querySelector<HTMLInputElement>('input[aria-label="成员 ID"]')
      ?.value !== "member-1" ||
    !document.querySelector('button[aria-label="复制成员 ID"]') ||
    calls.slice(before + 1).join() !== `provision ${selected} verified` ||
    refreshed !== 1
  )
    throw new Error(
      "show the authoritative result and refresh once after success"
    )
}

async function exerciseCheck() {
  const calls: string[] = []
  const checkedAt = "2026-01-01T01:00:00Z"
  const verified = { status: "verified", checkedAt }
  root.render(
    <Providers
      directory={{
        items: [
          {
            id: "second",
            type: "dingtalk",
            displayName: "企业应用",
            tenantId: "corp",
            clientId: "app",
            enabled: true,
            autoCreateMembers: false,
            autoReactivateMembers: false,
            authorizationStatus: "active",
            revision: 1,
            createdAt: checkedAt,
          },
        ],
        dingTalkCallback: "https://example.test/login",
        dingTalkLinkCallback: "https://example.test/link",
        feishuCallback: "",
        feishuLinkCallback: "",
      }}
      enabled
      system={false}
      base="/api/organizations/example"
      csrf="csrf"
      selectedId="second"
      onComplete={() => {
        throw new Error("unexpected mutation")
      }}
      save={async (path, init) => {
        calls.push(
          [init.method, path, JSON.parse(String(init.body)).query].join(" ")
        )
        if (calls.length > 1)
          return {
            revision: 1,
            applicationToken: verified,
            employeeSearch: { status: "denied", checkedAt },
            employeeDetail: { status: "unchecked" },
            requestReference: "check-reference",
          }
        return {
          revision: 1,
          applicationToken: verified,
          employeeSearch: verified,
          employeeDetail: { status: "unchecked" },
          match: "none",
        }
      }}
    />
  )
  await until(() => !!button("检查通讯录"), "manual check missing")
  const input = document.querySelector<HTMLInputElement>("#dt-check-name")!
  const enter = (value: string) => {
    Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value"
    )!.set!.call(input, value)
    input.dispatchEvent(new Event("input", { bubbles: true }))
  }
  enter("Example")
  await until(
    () => button("检查通讯录")?.disabled === false,
    "enable manual check"
  )
  if (calls.length) throw new Error("unexpected automatic provider call")
  button("检查通讯录")!.click()
  const result = () => input.closest("form")!.querySelector("[role=status]")!
  await until(
    () => !!result().textContent?.includes("未找到可见员工"),
    "explain empty search"
  )
  if (
    calls.join() !==
      "POST /api/organizations/example/providers/dingtalk/second/directory-check Example" ||
    result().querySelectorAll("time").length !== 2 ||
    !result().textContent?.includes("未检查")
  ) {
    throw new Error("expected scoped check and two observations")
  }
  enter("Changed")
  await until(() => !result().textContent, "clear stale observations")
  button("检查通讯录")!.click()
  await until(
    () =>
      result().querySelector<HTMLInputElement>('input[aria-label="请求编号"]')
        ?.value === "check-reference",
    "show a request reference for a failed check"
  )
}

async function exercisePolicy() {
  let saved = ""
  const path =
    "/api/organizations/example/oidc-applications/example/authentication-policy"
  root.render(
    <AuthenticationPolicy
      base="/api/organizations/example"
      path={path}
      owner={false}
      csrf="test"
      request={async <T,>(url: string, options?: RequestInit): Promise<T> => {
        if (url.endsWith("/providers"))
          return {
            items: [
              {
                id: "source-id",
                type: "dingtalk",
                displayName: "团队应用",
                clientId: "demo",
                enabled: true,
                authorizationStatus: "active",
              },
            ],
          } as T
        if (url !== path) throw new Error("incorrect policy path")
        if (options?.method === "PUT") {
          saved = String(options.body)
          return JSON.parse(saved) as T
        }
        return { publisherMethods: ["dingtalk"], methods: ["dingtalk"] } as T
      }}
    />
  )
  await until(() => !!button("保存登录方式"), "load authentication policy")
  const option = (text: string) =>
    [...document.querySelectorAll("label")]
      .find((l) => l.textContent?.includes(text))!
      .querySelector<HTMLElement>("[role=checkbox]")!
  if (
    !option("钉钉").hasAttribute("disabled") &&
    !option("钉钉").hasAttribute("data-disabled")
  )
    throw new Error("consumer can change publisher policy")
  option("仅允许指定的钉钉身份源").click()
  await until(
    () => !!button("保存登录方式")?.disabled,
    "require explicit source"
  )
  option("团队应用").click()
  await until(
    () => button("保存登录方式")?.disabled === false,
    "allow selected source"
  )
  button("保存登录方式")!.click()
  await until(
    () => !!document.body.textContent?.includes("登录方式已保存"),
    "save policy"
  )
  if (JSON.parse(saved).dingTalkProviderIds.join() !== "source-id")
    throw new Error("wrong source identity")
}

async function exerciseScopeSelection() {
  const path = "/api/organizations/org/api-access/client/reports"
  let saved = ""
  const scopes = ["read", "publish"]
  const request = async <T,>(url: string, options?: RequestInit) => {
    if (url.startsWith("/api/organizations/org/members?"))
      return { items: [{ id: "reader", displayName: "Reader" }] } as T
    if (url === path && !options)
      return {
        clientId: "client",
        resourceId: "reports",
        review: "approval",
        selected: scopes,
        available: scopes.map((name) => ({ name, description: name })),
        decisions: [
          {
            authority: "consumer",
            scopes: ["read"],
            preauthorized: false,
            selections: [
              { scope: "read", mode: "all", memberIds: [], groupIds: [] },
            ],
          },
        ],
      } as T
    const body = String(options?.body)
    if (url === path + "/preview/reader" && options?.method === "POST") {
      const choices = JSON.parse(body).decisions[0].selections
      if (
        choices.length !== 2 ||
        choices.some(
          (s: { memberIds: string[] }) => s.memberIds.join() !== "reader"
        )
      )
        throw new Error("missing batch edit")
      return {
        admitted: true,
        before: [],
        after: scopes.map((scope) => ({
          scope,
          mode: "selected",
          direct: true,
          eligible: true,
          groupIds: [],
        })),
      } as T
    }
    if (url === path && options?.method === "PUT") {
      saved = body
      return { saved: true } as T
    }
    throw new Error("unexpected access request")
  }
  root.render(
    <APIAccess
      owner={{ id: "org", displayName: "Library" }}
      request={request}
      csrf="test"
    />
  )
  await until(() => !!button("API 授权"), "open approvals")
  button("API 授权")!.click()
  await until(() => !!button("查询授权"), "open review")
  document.querySelector<HTMLInputElement>("#access-client")!.value = "client"
  document.querySelector<HTMLInputElement>("#access-resource")!.value =
    "reports"
  button("查询授权")!.click()
  await until(() => !!button("确认保存"), "read approval")
  const option = [...document.querySelectorAll("label")].find((l) =>
    l.textContent?.includes("publish")
  )!
  option.querySelector<HTMLElement>("[role=checkbox]")!.click()
  await until(() => button("确认保存")!.disabled, "require explicit choice")
  for (const scope of scopes) {
    document
      .querySelector<HTMLElement>(`[aria-label="批量设置 ${scope}"]`)!
      .click()
    await tick()
  }
  button("指定名单")!.click()
  await until(
    () => !!document.body.textContent?.includes("名单为空"),
    "empty restricted lists stay closed"
  )
  button("查找")!.click()
  await until(() => !!button("加入勾选名单"), "find member")
  button("加入勾选名单")!.click()
  await tick()
  button("预览资格")!.click()
  await until(
    () => !!document.body.textContent?.includes("直接选中"),
    "explain matching paths"
  )
  const select = document.querySelector<HTMLSelectElement>(
    '[aria-label="read 成员范围"]'
  )!
  select.value = "all"
  select.dispatchEvent(new Event("change", { bubbles: true }))
  await until(
    () => !document.body.textContent?.includes("直接选中"),
    "hide outdated preview"
  )
  button("确认保存")!.click()
  await until(() => !!saved, "save single edit")
  const decisions = JSON.parse(saved).decisions
  if (
    decisions[0].selections.length !== 1 ||
    decisions[0].selections[0].scope !== "publish"
  )
    throw new Error("unrelated scope rewritten")
}

async function exerciseCorrection() {
  const state: Lifecycle = {
    revision: 5,
    creationSource: "external",
    authority: "binding",
    departureId: "departure",
    manualBlock: true,
    departed: true,
    formerAdministrator: true,
    sources: [
      {
        type: "dingtalk",
        displayName: "Primary",
        bindingId: "binding",
        providerId: "provider",
        enabled: true,
        departed: false,
        current: true,
      },
    ],
    groups: [{ id: "group", displayName: "Engineering" }],
    applications: [{ id: "client", displayName: "Other" }],
    skippedGroups: 1,
    skippedApplications: 0,
    skippedApiScopes: 3,
    apiScopes: ["read", "write"].map((scope) => ({
      scope,
      description: scope,
      review: "choice-" + scope,
      clientName: "Reader",
      clientId: "web",
      displayName: "Reports",
      resourceId: "reports",
      resourceUri: "https://reports.example.test",
    })),
  }
  let saved = false
  let previews = 0
  root.render(
    <MemberLifecycle
      state={state}
      readOnly={false}
      save={async (input, apply) => {
        if (
          input.action !== "correct" ||
          input.groupIds?.join() !== "group" ||
          input.clientIds?.length !== 0 ||
          input.apiScopeReviews?.join() !== "choice-read" ||
          input.confirmation !== (apply ? "review" : undefined)
        )
          throw new Error("unexpected recovery selection")
        if (!apply) previews++
        return {
          ...state,
          confirmation: "review",
          admissionAfter: [{ id: "allowed", displayName: "Current roster" }],
        }
      }}
      onComplete={() => {
        saved = true
      }}
    />
  )
  await until(() => !!button("处理离职限制"), "show lifecycle card")
  button("处理离职限制")!.click()
  const option = (name: string) =>
    [...document.querySelectorAll("label")]
      .find((l) => l.textContent?.includes(name))
      ?.querySelector("input")
  await until(() => !!option("纠正误判"), "offer explicit correction")
  option("纠正误判")!.click()
  await until(() => !!option("Engineering"), "show surviving choices")
  if (
    option("Engineering")!.checked ||
    option("Other")!.checked ||
    option("read")!.checked ||
    option("write")!.checked
  )
    throw new Error("no automatic restoration")
  option("Engineering")!.click()
  option("read")!.click()
  button("预览影响")!.click()
  await until(() => !!button("确认执行"), "confirm only after review")
  const review = document.querySelector("[role=dialog]")!.textContent!
  if (
    saved ||
    previews !== 1 ||
    !review.includes("Current roster") ||
    !review.includes("人工封禁将继续生效") ||
    !review.includes("重新任命") ||
    !review.includes("API 申请资格 3 项") ||
    !option("read")!.disabled ||
    !option("Engineering")!.disabled
  )
    throw new Error("incomplete or mutable recovery review")
  button("确认执行")!.click()
  await until(() => saved, "commit reviewed selections")
}

async function exerciseSignInCheck(fromMember: boolean) {
  let refreshed = false
  const member = { id: "member", displayName: "Alex" }
  const app = { id: "app", displayName: "Analytics", protocol: "saml" }
  async function request(path: string, init: RequestInit) {
    if (
      init.method !== "GET" ||
      !path.startsWith("/api/organizations/org/members")
    )
      throw new Error("unexpected sign-in check")
    if (!path.includes("sign-in-checks")) return { items: [member] }
    return {
      items: [
        {
          member,
          application: app,
          result: refreshed ? "clear" : "blocked",
          checkedAt: "2026-01-01T00:00:00Z",
          owner: false,
          blockers: refreshed ? [] : ["missingUsername"],
          uncertain: [],
          username: refreshed ? "mapped" : "missingUsername",
          methods: [{ method: "phone", reasons: [] }],
          admission: { mode: "all", direct: false, groups: [] },
        },
      ],
    }
  }
  root.render(
    fromMember ? (
      <SignInCheck key="member" request={request} org="org" member="member" />
    ) : (
      <SignInCheck key="app" request={request} org="org" application="app" />
    )
  )
  const checkLabel = fromMember ? "登录与权限检查" : "登录检查"
  await until(
    () => !!button(checkLabel) && !document.querySelector("[role=dialog]"),
    "missing sign-in check"
  )
  button(checkLabel)!.click()
  const row = () =>
    [...document.querySelectorAll("button")].find((b) =>
      b.textContent?.includes(fromMember ? "Analytics" : "Alex")
    )
  await until(() => !!row(), "no match")
  row()!.click()
  await until(() => !!button("重新检查"), "missing report")
  if (
    !document.body.textContent?.includes("未设置用户名") ||
    document.body.textContent?.includes("配置用户名映射") ||
    !document.querySelector('a[href="/organizations/org/members/member"]')
  )
    throw new Error("wrong consumer actions")
  refreshed = true
  button("重新检查")!.click()
  await until(
    () => !!document.body.textContent?.includes("未发现阻碍"),
    "stale check"
  )
}

async function exerciseBatch(mode: "retry" | "revoked" | "closed") {
  async function click(label: string) {
    await until(
      () => button(label)?.disabled === false,
      "unavailable batch action " + label
    )
    button(label)!.click()
    await tick()
  }
  const attempts: string[] = []
  let live = 0,
    max = 0
  let refreshed = 0
  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    if (path.endsWith("/sources"))
      return {
        items: [
          {
            id: "first",
            canProvision: true,
            type: "feishu",
            displayName: "Example",
          },
        ],
      } as T
    const data = JSON.parse(String(init?.body))
    if (data.providerId !== "first") throw new Error("wrong source")
    if (path.endsWith("/search")) {
      const items = Array.from({ length: data.offset ? 41 : 10 }, (_, i) => ({
        displayName: "Alex",
        employeeId: "emp" + (data.offset + i),
        selection: "s" + (data.offset + i),
        jobNumber: "00" + (data.offset + i),
      }))
      return { items, nextOffset: data.offset ? undefined : 10 } as T
    }
    if (path.endsWith("/batch-evidence"))
      return { evidence: data.selection } as T
    if (path.endsWith("/batch-preview")) {
      if (
        new Set(data.evidence).size !== data.evidence.length ||
        data.evidence.length > 50
      )
        throw new Error("wrong batch")
      return {
        items: data.evidence.map((s: string, index: number) => ({
          index,
          confirmation: "ok" + s,
          reuse: s === "s1",
          waiting: s === "s4" ? "activation" : undefined,
        })),
      } as T
    }
    if (path.endsWith("/batch-confirm")) {
      if (data.confirmation !== "ok" + data.selection)
        throw new Error("unreviewed row")
      live++
      max = Math.max(live, max)
      attempts.push(data.selection)
      if (mode === "revoked") throw new RequestError(403, "denied", "forbidden")
      if (mode === "closed")
        await new Promise<void>((resolve) => setTimeout(resolve, 100))
      await tick()
      live--
      if (
        data.selection === "s3" &&
        attempts.filter((s) => s === "s3").length === 1
      )
        throw new RequestError(
          429,
          "retry",
          "provider_rate_limited",
          "employeeDetail"
        )
      return {
        memberId: "id" + data.selection,
        created: data.selection !== "s1",
      } as T
    }
    throw new Error("unexpected operation")
  }
  root.render(
    <MemberDirectory
      key={mode}
      request={request}
      org="example"
      csrf=""
      onProvisioned={() => refreshed++}
    />
  )
  await until(
    () => !!button("从通讯录添加") && !document.querySelector("[role=dialog]"),
    "no batch"
  )
  await click("从通讯录添加")
  const input = () => document.querySelector<HTMLInputElement>("#dt-name")
  await until(() => input()?.disabled === false, "no batch search")
  Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value"
  )!.set!.call(input(), "Alex")
  input()!.dispatchEvent(new Event("input", { bubbles: true }))
  await until(() => button("查询")?.disabled === false, "search unavailable")
  await click("查询")
  await until(() => !!button("选择"), "no selection")
  await click("选择")
  await until(() => !!button("已选择"), "not selected")
  await click("查询")
  await until(
    () => !!button("已选择") && !!button("加载更多"),
    "lost cross-query choice"
  )
  if (mode !== "retry") {
    for (let n = 1; n < 5; n++) await click("选择")
    await click("预览")
    await click("确认添加")
    if (mode === "closed") {
      root.render(<div />)
      await new Promise<void>((resolve) => setTimeout(resolve, 150))
    } else {
      await until(
        () => !!document.body.textContent?.includes("已停止提交"),
        "missing revocation feedback"
      )
    }
    if (attempts.length < 1 || attempts.length > 2)
      throw new Error("started another write after stopping")
    return
  }
  await click("加载更多")
  await until(
    () => document.querySelectorAll("tbody tr").length === 51,
    "no next page"
  )
  for (let i = 1; i < 50; i++) {
    await click("选择")
    await tick()
  }
  if (!button("选择")?.disabled) throw new Error("51st employee selectable")
  await click("预览")
  await until(() => button("确认添加")?.disabled === false, "preview not ready")
  if (
    attempts.length ||
    !document.body.textContent?.includes("预计新建 49") ||
    !document.body.textContent?.includes("等待激活")
  )
    throw new Error("wrong preview")
  await click("移除")
  await until(
    () =>
      !!document.body.textContent?.includes("预计新建 48") &&
      button("确认添加")?.disabled === false,
    "preview not recomputed"
  )
  await click("确认添加")
  await until(
    () => button("仅重试失败项")?.disabled === false,
    "no failed-only retry"
  )
  if (
    attempts.length !== 49 ||
    max > 2 ||
    attempts.includes("s0") ||
    !refreshed
  )
    throw new Error("write scope")
  await click("仅重试失败项")
  await until(
    () => !button("仅重试失败项") && button("查看新建成员")?.disabled === false,
    "retry pending"
  )
  if (Number(attempts.length) !== 50 || attempts.at(-1) !== "s3")
    throw new Error("retried completed entries")
  await click("查看新建成员")
  await until(() => !!button("查看全部结果"), "missing creation filter")
  if (
    document.querySelector('a[href$="/ids1"]') ||
    !document.querySelector('a[href$="/ids3"]')
  )
    throw new Error("wrong created links")
}
async function exerciseGroupDirectory() {
  const base = "/api/organizations/example"
  const changes: boolean[] = []
  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    if (
      path === base + "/oidc-applications/app/group-visibility" &&
      !init?.method
    )
      return {
        groups: [{ id: "group", displayName: "Editors" }],
        groupDirectoryAvailable: true,
        groupDirectoryRead: false,
        revision: 1,
        activationId: "",
      } as T
    if (
      path !== base + "/application-identities/app/group-directory-read" ||
      init?.method !== "PUT" ||
      new Headers(init.headers).get("X-CSRF-Token") !== "test"
    )
      throw new Error("unexpected group directory write")
    const { enabled } = JSON.parse(String(init.body))
    changes.push(enabled)
    return { groupDirectoryRead: enabled } as T
  }
  root.render(
    <GroupVisibility base={base} clientId="app" csrf="test" request={request} />
  )
  const grant = "授予组目录读取权限"
  const revoke = "撤销组目录读取权限"
  await until(() => !!button(grant), "missing directory control")
  if (!document.body.textContent?.includes("空组和登录成员未加入的组"))
    throw new Error("missing scope warning")
  button(grant)!.click()
  await until(() => !!button(revoke), "grant not shown")
  button("移除")!.click()
  await until(() => !button("移除"), "pending selection missing")
  button(revoke)!.click()
  await until(() => !!button(grant)?.disabled, "grant before saving selection")
  if (
    changes.join() !== "true,false" ||
    button("保存可见范围")?.disabled !== false
  )
    throw new Error("grant changed the group selection")
}

void (async () => {
  for (const count of [2, 1, 0]) await exercise(count)
  await exercise(1, false)
  await exerciseBatch("retry")
  await exerciseBatch("revoked")
  await exerciseBatch("closed")
  await exerciseCheck()
  await exercisePolicy()
  await exerciseCorrection()
  await exerciseScopeSelection()
  await exerciseSignInCheck(true)
  await exerciseSignInCheck(false)
  await exerciseGroupDirectory()
  document.body.dataset.verdict = "passed"
})().catch((error: Error) => {
  document.body.dataset.verdict = error.message
})

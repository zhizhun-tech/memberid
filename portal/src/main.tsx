import { lazy, Suspense, useEffect, useState } from "react"
import { createPortal } from "react-dom"
import { createRoot } from "react-dom/client"
import {
  Alert,
  Avatar,
  Button,
  Card,
  ConfigProvider,
  Descriptions,
  Drawer,
  Dropdown,
  Flex,
  Grid,
  Layout,
  Menu,
  Result,
  Space,
  Spin,
  Tag,
  Typography,
  theme,
  type MenuProps,
} from "antd"
import {
  ApiOutlined,
  AppstoreOutlined,
  ArrowLeftOutlined,
  AuditOutlined,
  BankOutlined,
  ClockCircleOutlined,
  ClusterOutlined,
  DownOutlined,
  KeyOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuOutlined,
  MenuUnfoldOutlined,
  SettingOutlined,
  SwapOutlined,
  UserAddOutlined,
  TeamOutlined,
  UserOutlined,
} from "@ant-design/icons"
import zhCN from "antd/locale/zh_CN"
import { watchSession, type Controls, type Screen, type Workspace } from "./session.ts"
import { IdentityActions, Completion, finishState, SavedAccounts, addAccount } from "./identities.tsx"
import { linkTo, pages, resolvePage, type Page } from "./navigation.ts"
import { client, headers, organization, useRead, type Scope } from "./people.tsx"
import "./portal.css"

const Applications = lazy(() => import("./applications/index.tsx"))
const Organizations = lazy(() => import("./organizations.tsx"))
const Members = lazy(() => import("./members.tsx"))
const Groups = lazy(() => import("./groups.tsx"))
const History = lazy(() => import("./history.tsx"))
const Providers = lazy(() => import("./providers.tsx"))
const OrganizationPicker = lazy(() => import("./organization-picker.tsx"))

function Brand() {
  return (
    <Space size="small" className="brand">
      <Avatar shape="square" style={{ backgroundColor: theme.useToken().token.colorPrimary }}>
        M
      </Avatar>
      MemberID
    </Space>
  )
}

function SignOut({ controls }: { controls: Controls }) {
  return (
    <Button data-session-action="" onClick={controls.signOut}>
      退出登录
    </Button>
  )
}

const params = new URLSearchParams(location.search)
const signInError = params.get("loginError")
const added = params.has("accountAdded")
const changed = params.has("accountChanged")
if (signInError !== null || added || changed) history.replaceState(null, "", "/")

function Gate({ screen, controls }: { screen: Screen; controls: Controls }) {
  const [choose, setChoose] = useState(false)
  const { gate, canSignOut } = screen
  if (!gate) return null
  const messages = {
    signIn:
      signInError === "forbidden"
        ? "当前身份没有管理权限"
        : signInError === "unavailable"
          ? "登录服务暂不可用，请稍后重试"
          : signInError === "invalid_login" || signInError === "authorization_failed"
            ? "登录请求可能已过期或失效，请重新登录"
            : signInError !== null
              ? "登录未完成，请重新登录"
              : "",
    checking: "正在检查会话",
    signingOut: "正在退出登录",
    signedOut: "已退出管理门户",
    stale: "账号已变化，正在返回首页",
    expired: "当前会话已结束，请选择账号或重新登录",
    forbidden: "当前身份没有管理权限",
    unavailable: "暂时无法验证会话，请检查网络后重试",
    logoutFailed: "无法确认是否已退出，请重试",
  }
  const pending = gate === "checking" || gate === "signingOut"
  const login =
    "/auth/login?" + new URLSearchParams({ returnTo: location.pathname + location.search })
  const error = !pending && gate !== "signedOut" && !!messages[gate]
  return (
    <main className="gate">
      <Card style={{ width: "min(100%, 400px)" }}>
        <Brand />
        <h1>管理门户</h1>
        <div className="feedback" role={error ? "alert" : "status"}>
          {pending && <Spin size="small" />}
          {messages[gate]}
        </div>
        {!pending && (
          <div className="actions">
            {gate === "unavailable" ? (
              <Button type="primary" onClick={controls.retry}>
                重试
              </Button>
            ) : gate === "stale" ? (
              <Button type="primary" href="/">
                重新打开
              </Button>
            ) : (
              gate !== "logoutFailed" && (
                <Button type="primary" href={login}>
                  {signInError ? "重新登录" : "使用 MemberID 登录"}
                </Button>
              )
            )}
            {gate !== "logoutFailed" && gate !== "unavailable" && (
              <Button onClick={() => setChoose(true)}>切换账号</Button>
            )}
            {canSignOut && <SignOut controls={controls} />}
          </div>
        )}
      </Card>
      {choose && !pending && <SavedAccounts controls={controls} close={() => setChoose(false)} />}
    </main>
  )
}

function Expiry({ timestamp }: { timestamp: string }) {
  return (
    <time dateTime={timestamp}>
      {new Date(timestamp).toLocaleString("zh-CN", { hour12: false })}
    </time>
  )
}

function Account({ workspace, controls }: { workspace: Workspace; controls: Controls }) {
  if (finishState) return <Completion workspace={workspace} />
  return <Home workspace={workspace} controls={controls} />
}

type Entry = { name: string; icon: React.ReactNode; children: Page[] }
const platformMenu: Entry[] = [
  { name: "组织管理", icon: <BankOutlined />, children: ["organizations"] },
  { name: "成员管理", icon: <TeamOutlined />, children: ["allMembers"] },
  { name: "应用管理", icon: <AppstoreOutlined />, children: ["clients"] },
  { name: "审计日志", icon: <AuditOutlined />, children: ["audit"] },
  {
    name: "平台设置",
    icon: <SettingOutlined />,
    children: ["platformAdmins", "platformIdentity", "logout"],
  },
]
const organizationMenu: Entry[] = [
  { name: "身份管理", icon: <TeamOutlined />, children: ["members", "groups", "identity", "services"] },
  { name: "身份源管理", icon: <ClusterOutlined />, children: ["providers"] },
  { name: "应用管理", icon: <AppstoreOutlined />, children: ["uses", "owned"] },
  { name: "API 资源", icon: <ApiOutlined />, children: ["resources"] },
  { name: "授权管理", icon: <KeyOutlined />, children: ["directory", "approvals", "delegations"] },
  { name: "审计日志", icon: <AuditOutlined />, children: ["history"] },
  { name: "组织设置", icon: <SettingOutlined />, children: ["settings", "domains", "admins", "policy"] },
]

function AccountDetails({
  workspace,
  sessionOnly,
}: {
  workspace: Workspace
  sessionOnly: boolean
}) {
  const { session } = workspace
  const { actor } = session
  return (
    <Flex vertical gap="large">
      <Typography.Title level={4}>{sessionOnly ? "登录会话" : "个人账户"}</Typography.Title>
      <Descriptions
        bordered
        column={1}
        items={
          sessionOnly
            ? [
                {
                  key: "expiry",
                  label: "当前到期时间",
                  children: <Expiry timestamp={session.expiresAt} />,
                },
                {
                  key: "deadline",
                  label: "最晚到期时间",
                  children: <Expiry timestamp={session.absoluteExpiresAt} />,
                },
              ]
            : [
                { key: "actor", label: "姓名", children: actor.displayName },
                {
                  key: "role",
                  label: "管理角色",
                  children: actor.platform ? "平台管理员" : "组织管理员",
                },
                {
                  key: "member",
                  label: "成员 ID",
                  children: <Typography.Text copyable>{actor.memberId}</Typography.Text>,
                },
                {
                  key: "org",
                  label: "所属组织 ID",
                  children: <Typography.Text copyable>{actor.organizationId}</Typography.Text>,
                },
              ]
        }
      />
      {!sessionOnly && <IdentityActions workspace={workspace} />}
    </Flex>
  )
}

function Home({ workspace, controls }: { workspace: Workspace; controls: Controls }) {
  const {
    session: { actor },
    warning,
  } = workspace
  const [url, setUrl] = useState(() => new URL(location.href))
  const [choose, setChoose] = useState(added)
  const [collapsed, collapse] = useState(false)
  const [open, drawer] = useState(false)
  const desktop = Grid.useBreakpoint().lg
  const { token } = theme.useToken()
  const route = resolvePage(actor, url)
  const { org, page, invite, destination } = route ?? {}
  const organizationId = org ?? actor.organizationId
  const system = actor.platform && org === actor.organizationId
  const current = useRead<{ displayName: string }>(workspace, org ?? "", async (signal) =>
    org
      ? client.GET(organization, {
          params: { path: { organizationId }, header: headers(workspace) },
          signal,
        })
      : { data: { displayName: "" } }
  )
  const homeOrganization = useRead<{ displayName: string }>(workspace, actor.organizationId, (signal) =>
    client.GET(organization, {
      params: { path: { organizationId: actor.organizationId }, header: headers(workspace) },
      signal,
    })
  )
  const accountOrganization = homeOrganization.data?.displayName ?? actor.organizationId
  const menu = org || !actor.platform ? organizationMenu : platformMenu
  const section = menu.find((item) => page && item.children.includes(page))
  const home = actor.platform ? "organizations" : "members"
  useEffect(() => {
    const navigate = () => {
      setUrl(new URL(location.href))
      drawer(false)
    }
    window.addEventListener("popstate", navigate)
    return () => window.removeEventListener("popstate", navigate)
  }, [])
  useEffect(() => {
    document.title = (page ? pages[page][0] : "管理门户") + " · MemberID"
  }, [page])
  function go(path: string) {
    drawer(false)
    if (path === location.pathname + location.search) return
    history.pushState(null, "", path)
    setUrl(new URL(location.href))
    window.scrollTo(0, 0)
  }
  function entry(key: Page, icon?: React.ReactNode) {
    const href = linkTo(key, org)
    return {
      key,
      icon,
      label: (
        <a
          href={href}
          aria-current={page === key ? "page" : undefined}
          onClick={(event) => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
            event.preventDefault()
            go(href)
          }}
        >
          {pages[key][0]}
        </a>
      ),
    }
  }
  const items: MenuProps["items"] = menu.map(({ name, icon, children }) =>
    children.length === 1
      ? entry(children[0], icon)
      : {
          key: name,
          icon,
          label: name,
          children: children
            .filter((key) => key !== "directory" || !system)
            .map((key) => entry(key)),
        }
  )
  const navigation = (
    <nav aria-label="管理门户">
      {org && actor.platform && (
        <div className="return">
          <Button
            block
            icon={<ArrowLeftOutlined />}
            aria-label="返回平台管理"
            onClick={() => go(linkTo("organizations"))}
          >
            {desktop && collapsed ? null : "返回平台管理"}
          </Button>
        </div>
      )}
      <Menu
        key={org ?? "platform"}
        mode="inline"
        defaultOpenKeys={section ? [section.name] : []}
        selectedKeys={page ? [page] : []}
        items={items}
        style={{ borderInlineEnd: 0 }}
        onClick={({ key, domEvent }) => {
          if (
            domEvent.ctrlKey ||
            domEvent.metaKey ||
            domEvent.shiftKey ||
            domEvent.altKey ||
            domEvent.defaultPrevented
          )
            return
          go(linkTo(key as Page, org))
        }}
      />
    </nav>
  )
  const role = actor.platform ? "平台管理员" : "组织管理员"
  const scope: Scope = { organizationId, workspace }
  function content() {
    if (!page)
      return (
        <Result
          status="404"
          title="找不到此页面"
          extra={<Button onClick={() => go(linkTo(home))}>返回首页</Button>}
        />
      )
    if (page === "account" || page === "session")
      return <AccountDetails workspace={workspace} sessionOnly={page === "session"} />
    if (org && !current.data && page !== "settings") return current.status
    if (page === "organizations")
      return (
        <OrganizationPicker
          {...scope}
          invite={invite}
          destination={destination}
          select={(id) =>
            go(
              invite
                ? "/applications?" + new URLSearchParams({ org: id, [invite.protocol]: invite.id })
                : linkTo(destination ?? "members", id)
            )
          }
          admins={(id) => go(linkTo("admins", id))}
          configure={(id) => go(linkTo("settings", id))}
        />
      )
    if (page === "settings")
      return (
        <Organizations
          {...scope}
          changed={current.reload}
          openAdmins={() => go(linkTo("admins", org))}
        />
      )
    if (
      page === "members" ||
      page === "allMembers" ||
      page === "admins" ||
      page === "platformAdmins"
    )
      return (
        <Members
          {...scope}
          global={page === "allMembers"}
          admins={page === "admins" || page === "platformAdmins"}
        />
      )
    if (page === "groups") return <Groups {...scope} />
    if (page === "providers") return <Providers {...scope} />
    if (page === "history" || page === "audit")
      return <History {...scope} global={page === "audit"} />
    return <Applications {...scope} page={page} />
  }

  return (
    <Layout style={{ minHeight: "100dvh" }}>
      <Layout.Header
        className="portal-header"
        style={{
          background: token.colorBgContainer,
          borderBottom: "1px solid " + token.colorBorderSecondary,
          height: 60,
          lineHeight: "normal",
          paddingInline: desktop ? 24 : 12,
        }}
      >
        {desktop && <Brand />}
        <Button
          type="text"
          aria-label={desktop ? (collapsed ? "展开导航" : "收起导航") : "打开导航"}
          icon={
            desktop ? collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined /> : <MenuOutlined />
          }
          onClick={() => (desktop ? collapse(!collapsed) : drawer(true))}
        />
        <Typography.Text strong ellipsis={{ tooltip: true }} style={{ flex: 1 }}>
          {org ? (current.data?.displayName ?? "组织管理") : "平台管理"}
        </Typography.Text>
        {(desktop || system) && org && (
          <Tag color={system ? "blue" : "default"}>{system ? "系统组织" : "组织管理"}</Tag>
        )}
        <Dropdown
          trigger={["click"]}
          menu={{
            items: [
              { key: "switch", label: "切换账号", icon: <SwapOutlined /> },
              { key: "add", label: "添加账号", icon: <UserAddOutlined /> },
              { type: "divider" },
              { key: "account", label: "个人账户", icon: <UserOutlined /> },
              { key: "session", label: "登录会话", icon: <ClockCircleOutlined /> },
              { type: "divider" },
              { key: "signOut", label: "退出登录", icon: <LogoutOutlined />, danger: true },
            ],
            onClick: ({ key }) => {
              if (key === "add") return location.assign(addAccount)
              if (key === "switch") setChoose(true)
              else if (key === "signOut") controls.signOut()
              else go(linkTo(key as Page, org))
            },
          }}
        >
          <Button type="text" style={{ height: "auto" }} aria-label="账户菜单" data-session-action="">
            <Avatar
              size="small"
              style={{ backgroundColor: token.colorPrimaryBg, color: token.colorPrimary }}
            >
              {Array.from(actor.displayName)[0] || <UserOutlined />}
            </Avatar>
            <Flex vertical align="start" style={{ maxWidth: desktop ? 200 : "32vw" }}>
              <Typography.Text ellipsis={{ tooltip: true }}>{actor.displayName}</Typography.Text>
              <Typography.Text type="secondary" ellipsis={{ tooltip: true }}>
                {accountOrganization}
              </Typography.Text>
            </Flex>
            {desktop && <Typography.Text type="secondary">{role}</Typography.Text>}
            <DownOutlined />
          </Button>
        </Dropdown>
      </Layout.Header>
      {choose && <SavedAccounts controls={controls} close={() => setChoose(false)} />}
      <Layout hasSider={desktop}>
        {desktop ? (
          <Layout.Sider
            theme="light"
            width={216}
            collapsed={collapsed}
            trigger={null}
            collapsible
            style={{ borderInlineEnd: "1px solid " + token.colorBorderSecondary }}
          >
            {navigation}
          </Layout.Sider>
        ) : (
          <Drawer
            title={<Brand />}
            placement="left"
            size={276}
            open={open}
            onClose={() => drawer(false)}
            styles={{ body: { padding: 0 } }}
          >
            {navigation}
          </Drawer>
        )}
        <Layout.Content className="portal-content">
          {changed && (
            <Alert
              showIcon
              closable
              type="info"
              title="当前会话已更改。未提交的内容已清除，请核对账号后重新填写。"
            />
          )}
          {signInError && <Alert showIcon type="error" title="未能完成身份验证，请重新操作" />}
          <Card
            variant="borderless"
            styles={{ body: { padding: desktop ? token.paddingLG : token.paddingSM } }}
          >
            <Suspense key={url.pathname + url.search} fallback={<Spin />}>
              {content()}
            </Suspense>
          </Card>
        </Layout.Content>
      </Layout>
      {warning && (
        <div className="expiry" role="alert">
          <Alert
            showIcon
            type="warning"
            title={
              warning === "absolute"
                ? "会话即将结束，请保存更改并重新登录"
                : "会话即将因长时间未操作而结束"
            }
            action={
              warning === "idle" && (
                <Button data-session-action="" onClick={controls.continueSession}>
                  继续使用
                </Button>
              )
            }
          />
        </div>
      )}
    </Layout>
  )
}

function Portal() {
  const [screen, setScreen] = useState<Screen>({ gate: "checking", canSignOut: false })
  const [actions, setActions] = useState<Controls>()
  useEffect(() => {
    const session = watchSession(setScreen)
    setActions(session)
    return session.close
  }, [])
  const { token } = theme.useToken()
  if (!actions) return null
  return (
    <>
      <style>{`:root{font-family:${token.fontFamily};font-size:${token.fontSize}px;color:${token.colorText};background:${token.colorBgLayout};--muted-foreground:${token.colorTextSecondary};--border:${token.colorBorderSecondary};--primary-hover:${token.colorPrimaryText};--background:${token.colorFillQuaternary}}`}</style>
      {screen.workspace && <Account workspace={screen.workspace} controls={actions} />}
      {createPortal(<Gate key={screen.gate} screen={screen} controls={actions} />, document.getElementById("gate")!)}
    </>
  )
}

createRoot(document.getElementById("root")!).render(
  <ConfigProvider locale={zhCN}>
    <Portal />
  </ConfigProvider>
)

import { lazy, Suspense, useEffect, useState } from "react"
import { createPortal } from "react-dom"
import { createRoot } from "react-dom/client"
import { Alert, Avatar, Button, ConfigProvider, Spin, Tag } from "antd"
import zhCN from "antd/locale/zh_CN"
import { watchSession, type Controls, type Screen, type Workspace } from "./session.ts"
import { IdentityActions, Completion, finishState } from "./identities.tsx"
import { Administrator } from "./administrator.tsx"
import "../../internal/oidcprovider/brand.css"
import "./portal.css"

const Applications = lazy(() => import("./applications/index.tsx"))
const Organizations = lazy(() => import("./organizations.tsx"))
const Members = lazy(() => import("./members.tsx"))
const Groups = lazy(() => import("./groups.tsx"))
const History = lazy(() => import("./history.tsx"))
const Providers = lazy(() => import("./providers.tsx"))
const OrganizationPicker = lazy(() => import("./organization-picker.tsx"))

const tokens = getComputedStyle(document.documentElement)
const theme = {
  token: {
    fontFamily: tokens.fontFamily,
    colorText: tokens.color,
    colorTextSecondary: tokens.getPropertyValue("--muted-foreground").trim(),
    colorPrimary: tokens.getPropertyValue("--primary").trim(),
    colorPrimaryHover: tokens.getPropertyValue("--primary-hover").trim(),
    colorBorder: tokens.getPropertyValue("--border").trim(),
    borderRadius: 9,
    controlHeight: 38,
  },
}

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark" aria-hidden="true">
        M
      </span>
      MemberID
    </div>
  )
}

function SignOut({ controls }: { controls: Controls }) {
  return (
    <Button data-session-action="" onClick={controls.signOut}>
      退出登录
    </Button>
  )
}

const signInError = new URLSearchParams(location.search).get("loginError")
if (signInError !== null) history.replaceState(null, "", "/")

function Gate({ screen, controls }: { screen: Screen; controls: Controls }) {
  const { gate, canSignOut } = screen
  if (!gate) return null
  const messages = {
    signIn:
      signInError === "forbidden"
        ? "当前身份没有管理权限"
        : signInError === "unavailable"
          ? "登录服务暂不可用，请稍后重试"
          : signInError !== null
            ? "登录未完成，请重新登录"
            : "",
    checking: "正在检查会话",
    signingOut: "正在退出登录",
    signedOut: "已退出管理门户",
    stale: "登录身份已变化，请重新打开门户",
    expired: "会话已过期，请重新登录",
    forbidden: "当前身份没有管理权限",
    resume: "继续使用前需要验证会话",
    unavailable: "暂时无法验证会话，请检查网络后重试",
    logoutFailed: "无法确认是否已退出，请重试",
  }
  const pending = gate === "checking" || gate === "signingOut"
  const login =
    "/auth/login?" + new URLSearchParams({ returnTo: location.pathname + location.search })
  const error = !pending && gate !== "signedOut" && gate !== "resume" && !!messages[gate]
  return (
    <main className="gate">
      <section>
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
            ) : gate === "resume" ? (
              <Button type="primary" onClick={controls.continueSession}>
                继续使用
              </Button>
            ) : gate === "stale" ? (
              <Button type="primary" href="/">
                重新打开
              </Button>
            ) : (
              gate !== "logoutFailed" && (
                <Button type="primary" href={login}>
                  使用 MemberID 登录
                </Button>
              )
            )}
            {canSignOut && <SignOut controls={controls} />}
          </div>
        )}
      </section>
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

function Home({ workspace, controls }: { workspace: Workspace; controls: Controls }) {
  const { session, warning } = workspace
  const { actor } = session
  const [route, setRoute] = useState(location.pathname)
  const [selected, select] = useState(actor.organizationId)
  const organizationId = actor.platform ? selected : actor.organizationId
  const scoped = [
    "/organizations",
    "/members",
    "/applications",
    "/groups",
    "/history",
    "/providers",
  ].includes(route)
  useEffect(() => {
    const navigate = () => setRoute(location.pathname)
    window.addEventListener("popstate", navigate)
    return () => window.removeEventListener("popstate", navigate)
  }, [])
  return (
    <>
      <header className="top">
        <div className="frame">
          <Brand />
          <span className="product">管理门户</span>
          <SignOut controls={controls} />
        </div>
      </header>
      <main className="frame account">
        <div className="identity">
          <Avatar
            size={56}
            style={{ backgroundColor: "#e1e9ff", color: "var(--primary)", fontWeight: 600 }}
          >
            {Array.from(actor.displayName)[0] || "M"}
          </Avatar>
          <div>
            <h1>{actor.displayName || "我的账号"}</h1>
            <Tag color="blue" style={{ color: "var(--primary-hover)" }}>
              {actor.platform ? "平台管理员" : "组织管理员"}
            </Tag>
          </div>
        </div>
        <div className="expiry" role="alert">
          {warning && (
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
          )}
        </div>
        <section className="detail">
          {signInError && <Alert showIcon type="error" title="未能完成身份验证，请重新操作" />}
          <nav aria-label="管理门户">
            {Object.entries({
              "/": "身份信息",
              "/session": "登录会话",
              "/administrators": "管理员权限",
              "/organizations": "组织",
              "/members": "成员",
              "/groups": "成员组",
              "/providers": "身份源",
              "/history": "操作记录",
              "/applications": "应用管理",
            }).map(([path, name]) => (
              <a
                key={path}
                href={path}
                aria-current={path === route ? "page" : undefined}
                onClick={(event) => {
                  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
                  event.preventDefault()
                  if (route !== path) history.pushState(null, "", path)
                  setRoute(path)
                }}
              >
                {name}
              </a>
            ))}
          </nav>
          {scoped && (
            <Suspense fallback={<Spin />}>
              <OrganizationPicker
                workspace={workspace}
                organizationId={organizationId}
                select={select}
              />
            </Suspense>
          )}
          {route === "/" ? (
            <dl>
              <dt>成员 ID</dt>
              <dd>
                <code>{actor.memberId}</code>
              </dd>
              <dt>组织 ID</dt>
              <dd>
                <code>{actor.organizationId}</code>
              </dd>
            </dl>
          ) : route === "/session" ? (
            <dl>
              <dt>当前到期时间</dt>
              <dd>
                <Expiry timestamp={session.expiresAt} />
              </dd>
              <dt>最晚到期时间</dt>
              <dd>
                <Expiry timestamp={session.absoluteExpiresAt} />
              </dd>
            </dl>
          ) : route === "/administrators" ? (
            <Administrator workspace={workspace} />
          ) : scoped ? (
            <Suspense key={organizationId} fallback={<Spin />}>
              {route === "/organizations" && (
                <Organizations
                  workspace={workspace}
                  organizationId={organizationId}
                  select={select}
                />
              )}
              {route === "/members" && (
                <Members workspace={workspace} organizationId={organizationId} />
              )}
              {route === "/groups" && (
                <Groups workspace={workspace} organizationId={organizationId} />
              )}
              {route === "/providers" && (
                <Providers workspace={workspace} organizationId={organizationId} />
              )}
              {route === "/history" && (
                <History workspace={workspace} organizationId={organizationId} />
              )}
              {route === "/applications" && (
                <Applications workspace={workspace} organizationId={organizationId} />
              )}
            </Suspense>
          ) : (
            <p role="status">找不到此页面</p>
          )}
          {route === "/" && <IdentityActions workspace={workspace} />}
        </section>
      </main>
    </>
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
  if (!actions) return null
  return (
    <>
      {screen.workspace && <Account workspace={screen.workspace} controls={actions} />}
      {createPortal(<Gate screen={screen} controls={actions} />, document.getElementById("gate")!)}
    </>
  )
}

createRoot(document.getElementById("root")!).render(
  <ConfigProvider locale={zhCN} theme={theme}>
    <Portal />
  </ConfigProvider>
)

import { browserAPI, type Session } from "./bff.ts"

type Gate =
  | "checking"
  | "signIn"
  | "expired"
  | "stale"
  | "forbidden"
  | "resume"
  | "unavailable"
  | "signingOut"
  | "logoutFailed"
  | "signedOut"

export type Workspace = {
  session: Session
  signal: AbortSignal
  warning?: "idle" | "absolute"
}

export type Screen = {
  workspace?: Workspace
  gate?: Gate
  canSignOut: boolean
}

const minute = 60_000
const warningWindow = 5 * minute

// Include sleep, clock rollback and the full round trip in the local budget.
function clock() {
  const start = Date.now()
  const tick = performance.now()
  return () => Math.max(Date.now() - start, performance.now() - tick)
}

export function watchSession(render: (screen: Screen) => void) {
  const api = browserAPI()
  const channel = new BroadcastChannel("memberid-admin-portal")
  const listeners = new AbortController()
  let check: AbortController | undefined
  let lifetime = new AbortController()
  let workspace: Workspace | undefined
  let csrf: string | undefined
  let gate: Gate | undefined = "checking"
  let focused: HTMLElement | null = null
  let nextActivity = 0
  let timer: number | undefined
  let elapsed = () => 0
  let budget = 0

  function show(next?: Gate) {
    gate = next
    // Shield synchronously on pagehide, including dialogs portalled into
    // the body. A suspended page must not briefly show an old identity.
    if (gate && workspace && !document.body.hasAttribute("data-shielded")) {
      focused = document.activeElement instanceof HTMLElement ? document.activeElement : null
    }
    document.body.toggleAttribute("data-shielded", !!gate)
    render({ workspace, gate, canSignOut: !!csrf && gate !== "signingOut" })
    if (!gate && focused) {
      focused.focus({ preventScroll: true })
      focused = null
    }
  }

  function discard() {
    window.clearTimeout(timer)
    check?.abort()
    check = undefined
    lifetime.abort()
    lifetime = new AbortController()
    workspace = undefined
    focused = null
  }

  function end(reason: Gate) {
    discard()
    // A denied administrator can still end the local browser session.
    if (reason !== "forbidden") csrf = undefined
    show(reason)
  }

  function unavailable() {
    window.clearTimeout(timer)
    check?.abort()
    check = undefined
    show("unavailable")
  }

  function inspectSoon() {
    window.clearTimeout(timer)
    const remaining = budget - elapsed()
    const delay = Math.min(minute, workspace?.warning ? remaining : remaining - warningWindow)
    timer = window.setTimeout(
      () => {
        if (document.hidden || !workspace) return
        if (overdue()) show("checking")
        void inspect()
      },
      Math.max(0, delay)
    )
  }

  function safeTime() {
    return Math.min(budget, minute + 15_000) - elapsed()
  }

  function overdue() {
    return safeTime() <= 0
  }

  async function inspect(activity = false) {
    if (gate === "signingOut" || listeners.signal.aborted || document.hidden) return
    if (activity && (!csrf || (gate && gate !== "resume"))) return
    if (check) return
    const pending = new AbortController()
    check = pending
    const signal = AbortSignal.any([pending.signal, AbortSignal.timeout(20_000)])
    const duration = clock()
    // A slow check cannot extend the previous observation's deadline.
    if (workspace && !gate) {
      window.clearTimeout(timer)
      timer = window.setTimeout(() => show("checking"), Math.max(0, safeTime()))
    }
    try {
      const result = await (activity && csrf ? api.activity(csrf, signal) : api.session(csrf, signal))
      if (pending.signal.aborted) return
      const { data: session, error, response } = result
      if (response.status === 401) {
        if (error?.code === "activity_required" && csrf && !activity) {
          window.clearTimeout(timer)
          return show("resume")
        }
        return end(csrf ? "expired" : "signIn")
      }
      if (response.status === 403) {
        return end(error?.code === "invalid_csrf" ? "stale" : "forbidden")
      }
      if (
        response.status !== 200 ||
        typeof session?.csrf !== "string" ||
        !session.csrf ||
        typeof session.actor?.memberId !== "string" ||
        !session.actor.memberId ||
        typeof session.actor.organizationId !== "string" ||
        !session.actor.organizationId ||
        typeof session.actor.platform !== "boolean" ||
        typeof session.actor.displayName !== "string"
      )
        return unavailable()
      const { actor } = session
      const previous = workspace?.session.actor
      if (
        (csrf && csrf !== session.csrf) ||
        (previous &&
          (actor.memberId !== previous.memberId ||
            actor.organizationId !== previous.organizationId ||
            actor.platform !== previous.platform))
      )
        return end("stale")

      const absolute = Date.parse(session.absoluteExpiresAt)
      const now = Date.parse(session.serverTime)
      budget = Math.min(absolute, Date.parse(session.expiresAt)) - now
      elapsed = duration
      if (!Number.isFinite(budget)) return unavailable()
      if (overdue()) return end("expired")
      if (!csrf) channel.postMessage("verify")
      csrf = session.csrf
      const warning =
        absolute - now - elapsed() <= warningWindow
          ? "absolute"
          : budget - elapsed() <= warningWindow
            ? "idle"
            : undefined
      workspace = { session, signal: lifetime.signal, warning }
      show(document.hidden ? "checking" : undefined)
      if (activity) channel.postMessage("activity")
      inspectSoon()
    } catch {
      if (!pending.signal.aborted) unavailable()
    } finally {
      if (check === pending) check = undefined
    }
  }

  async function signOut() {
    if (!csrf || gate === "signingOut") return
    discard()
    show("signingOut")
    try {
      const { response } = await api.logout(csrf, AbortSignal.timeout(20_000))
      if (listeners.signal.aborted) return
      if (response.status === 403) return end("stale")
      if (response.status !== 204 && response.status !== 401) return show("logoutFailed")
      window.history.replaceState(null, "", "/")
      end("signedOut")
      channel.postMessage("verify")
    } catch {
      if (!listeners.signal.aborted) show("logoutFailed")
    }
  }

  function suspend() {
    if (gate && gate !== "checking") return
    // A reply started before suspension is not evidence of access on return.
    window.clearTimeout(timer)
    check?.abort()
    check = undefined
    show("checking")
  }

  function resume() {
    if (gate && gate !== "checking") return
    if (document.hidden || overdue()) show("checking")
    if (!document.hidden) void inspect()
  }

  function report(event: Event) {
    if (gate || !workspace || document.hidden || !event.isTrusted) return
    if (overdue()) {
      event.preventDefault()
      event.stopImmediatePropagation()
      show("checking")
      void inspect()
      return
    }
    if (
      workspace.warning === "absolute" ||
      performance.now() < nextActivity ||
      (event.target instanceof Element && event.target.closest("[data-session-action]"))
    )
      return
    if (
      event instanceof KeyboardEvent &&
      (event.repeat ||
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        ["Shift", "Control", "Alt", "Meta", "Tab"].includes(event.key))
    )
      return
    nextActivity = performance.now() + 15_000
    void inspect(true)
  }

  const options = { signal: listeners.signal }
  for (const type of ["click", "input", "keydown"]) {
    window.addEventListener(type, report, { ...options, capture: true })
  }
  window.addEventListener("pagehide", suspend, options)
  window.addEventListener("pageshow", resume, options)
  window.addEventListener("focus", resume, options)
  document.addEventListener("visibilitychange", () => (document.hidden ? suspend() : resume()), options)
  window.addEventListener(
    "offline",
    () => {
      if (!gate || gate === "checking") unavailable()
    },
    options
  )
  channel.onmessage = ({ data }) => {
    if (!csrf || gate === "signingOut" || gate === "logoutFailed") return
    if (data === "verify") {
      check?.abort()
      check = undefined
      show("checking")
      void inspect()
    } else if (data === "activity" && (workspace?.warning || gate === "resume")) {
      void inspect()
    }
  }
  void inspect()
  return {
    signOut,
    retry() {
      show("checking")
      void inspect()
    },
    continueSession: () => inspect(true),
    close() {
      listeners.abort()
      channel.close()
      discard()
      document.body.removeAttribute("data-shielded")
    },
  }
}

export type Controls = ReturnType<typeof watchSession>

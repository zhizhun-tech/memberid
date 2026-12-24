import { browserAPI, type Session } from "./bff.ts"

type Gate =
  | "checking"
  | "signIn"
  | "expired"
  | "stale"
  | "forbidden"
  | "unavailable"
  | "signingOut"
  | "logoutFailed"
  | "signedOut"

export type Workspace = {
  session: Session
  signal: AbortSignal
  signOut: () => Promise<void>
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
  let absoluteBudget = 0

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

  // Start a fresh document at home. No route, pending confirmation or React
  // state from the old account may be carried into the new workspace.
  function changed() {
    end("stale")
    window.location.replace("/?accountChanged=1")
  }

  function unavailable() {
    window.clearTimeout(timer)
    check?.abort()
    check = undefined
    show("unavailable")
  }

  // Timers can shorten visibility but must never trigger a request or assert activity.
  function updateDeadlines() {
    window.clearTimeout(timer)
    if (!workspace) return
    const age = elapsed()
    const remaining = budget - age
    if (remaining <= 0) return end("expired")
    const absolute = absoluteBudget - age
    const warning = absolute <= warningWindow ? "absolute" : remaining <= warningWindow ? "idle" : undefined
    if (workspace.warning !== warning) workspace = { ...workspace, warning }
    // A warning must never lift a shield while another tab requests verification.
    show(document.hidden ? "checking" : gate)
    const delay = !warning
      ? remaining - warningWindow
      : warning === "idle"
        ? Math.min(remaining, absolute - warningWindow)
        : remaining
    timer = window.setTimeout(updateDeadlines, delay)
  }

  function overdue() {
    return elapsed() >= budget
  }

  async function inspect(activity = false) {
    if (gate === "signingOut" || listeners.signal.aborted || document.hidden) return
    if (activity && (!csrf || gate)) return
    if (check) return
    const pending = new AbortController()
    check = pending
    const signal = AbortSignal.any([pending.signal, AbortSignal.timeout(20_000)])
    const duration = clock()
    // Leave the previous local deadline armed during a foreground request.
    try {
      const result = await (activity && csrf ? api.activity(csrf, signal) : api.session(csrf, signal))
      if (pending.signal.aborted) return
      const { data: session, error, response } = result
      if (response.status === 401) {
        if (gate === "expired" || gate === "signedOut") return
        return end(csrf ? "expired" : "signIn")
      }
      if (response.status === 403) {
        return csrf && error?.code === "invalid_csrf" ? changed() : end("forbidden")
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
        return changed()

      const absolute = Date.parse(session.absoluteExpiresAt)
      const now = Date.parse(session.serverTime)
      absoluteBudget = absolute - now
      budget = Math.min(absoluteBudget, Date.parse(session.expiresAt) - now)
      elapsed = duration
      if (!Number.isFinite(budget)) return unavailable()
      if (overdue()) return end("expired")
      if (!csrf) channel.postMessage("verify")
      csrf = session.csrf
      workspace = { session, signal: lifetime.signal, signOut }
      gate = undefined
      if (activity) channel.postMessage("activity")
      updateDeadlines()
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
      if (response.status === 403) return changed()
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
    if (gate && !["checking", "signIn", "expired", "signedOut", "forbidden"].includes(gate)) return
    if (workspace && (document.hidden || overdue())) show("checking")
    if (!document.hidden) void inspect()
  }

  function report(event: Event) {
    if (gate || !workspace || document.hidden || !event.isTrusted) return
    if (overdue()) {
      event.preventDefault()
      event.stopImmediatePropagation()
      end("expired")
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
  function verify() {
    if (gate === "signingOut" || gate === "logoutFailed" || gate === "stale") return
    check?.abort()
    check = undefined
    show("checking")
    void inspect()
  }
  window.addEventListener("memberid-check", verify, options)
  channel.onmessage = ({ data }) => {
    if (data === "verify") verify()
    else if (data === "activity" && workspace?.warning) {
      void inspect()
    }
  }
  void inspect()
  return {
    signOut,
    switched() {
      channel.postMessage("verify")
      changed()
    },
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

import { RequestError } from "./request-error.ts"

type SessionView = {
  actor: {
    memberId: string
    organizationId: string
    displayName: string
    platform: boolean
  }
  csrf: string
  serverTime: string
  expiresAt: string
  absoluteExpiresAt: string
}

type Request = <T>(path: string, init?: RequestInit) => Promise<T>
export type Session = Pick<SessionView, "actor" | "csrf"> & {
  request: Request
  signOut: () => Promise<void>
}

export type SessionState =
  | { status: "checking" }
  | { status: "unavailable"; retry: () => void }
  | { status: "signedOut"; expired: boolean }
  | {
      status: "active"
      session: Session
      warning?: "idle" | "absolute"
      continueSession: () => Promise<void>
    }

const minute = 60_000
const warningWindow = 5 * minute

// Charge the entire round trip against the server's remaining lifetime.
// Wall time covers system sleep and monotonic time covers a clock set back.
function clock() {
  const start = Date.now()
  const tick = performance.now()
  return () => Math.max(Date.now() - start, performance.now() - tick)
}

export function watchSession(
  http: Request,
  render: (state: SessionState) => void
) {
  const channel = new BroadcastChannel("memberid-console")
  const listeners = new AbortController()
  let check: AbortController | undefined
  let resources: AbortController | undefined
  let session: Session | undefined
  let previousCSRF: string | undefined
  let remaining = () => 0
  let sinceCheck = () => 0
  let nextActivity = 0
  let timer: number | undefined
  let unavailable = false
  let signingOut = false
  let warning: "idle" | "absolute" | undefined
  let focused: HTMLElement | null = null

  // Include portalled forms. Keep the mounted tree intact across a successful
  // check of the same session, including selection and unsaved edits.
  function shield() {
    if (!session || document.body.inert) return
    focused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
    document.body.inert = true
    document.body.classList.add("session-pending")
  }

  function reveal() {
    if (!document.body.classList.contains("session-pending")) return
    document.body.classList.remove("session-pending")
    document.body.inert = false
    if (session) focused?.focus({ preventScroll: true })
    focused = null
  }

  function clear() {
    window.clearTimeout(timer)
    check?.abort()
    resources?.abort()
    check = undefined
    session = undefined
    warning = undefined
    reveal()
  }

  function failed() {
    clear()
    unavailable = true
    render({
      status: "unavailable",
      retry: () => {
        unavailable = false
        render({ status: "checking" })
        void inspect()
      },
    })
  }

  function signedOut(explicit: boolean) {
    if (session && !explicit) channel.postMessage("check")
    clear()
    if (explicit) {
      window.history.replaceState(null, "", "/")
      previousCSRF = undefined
    }
    render({ status: "signedOut", expired: !!previousCSRF })
  }

  function bind(view: SessionView): Session {
    const { actor, csrf } = view
    resources = new AbortController()
    const lifetime = resources.signal
    async function request<T>(path: string, init?: RequestInit): Promise<T> {
      // Reads and writes belong to the same page generation. Never complete
      // an old form's callbacks after a switch, logout or failed check.
      const signal = init?.signal
        ? AbortSignal.any([init.signal, lifetime])
        : lifetime
      signal.throwIfAborted()
      const headers = new Headers(init?.headers)
      headers.set("X-CSRF-Token", csrf)
      try {
        const value = await http<T>(path, { ...init, headers, signal })
        signal.throwIfAborted()
        return value
      } catch (error) {
        if (!signal.aborted) {
          if (
            !(error instanceof RequestError) ||
            error.code === "session_unavailable"
          )
            failed()
          else if (error.status === 401 || error.code === "invalid_csrf") {
            shield()
            void inspect()
          }
        }
        throw error
      }
    }
    return {
      actor,
      csrf,
      request,
      signOut: async () => {
        signingOut = true
        check?.abort()
        try {
          await request("/api/logout", {
            method: "POST",
            signal: AbortSignal.timeout(15_000),
          })
          signedOut(true)
          channel.postMessage("logout")
        } finally {
          signingOut = false
          if (session) void inspect()
        }
      },
    }
  }

  // A suspended page can miss the normal check even without a visibility
  // event. Require a new observation before accepting the first input.
  function needsCheck() {
    return remaining() <= 0 || sinceCheck() > minute + 15_000
  }

  function schedule() {
    window.clearTimeout(timer)
    if (!session) return
    const left = remaining()
    const delay = Math.min(minute, warning ? left : left - warningWindow)
    timer = window.setTimeout(
      () => {
        if (needsCheck()) shield()
        if (!document.hidden) void inspect()
      },
      Math.max(0, delay)
    )
  }

  async function inspect(activity = false, logout = false) {
    if (signingOut || listeners.signal.aborted) return
    check?.abort()
    const current = new AbortController()
    check = current
    const signal = AbortSignal.any([
      current.signal,
      AbortSignal.timeout(15_000),
    ])
    const elapsed = clock()
    try {
      const view = await http<SessionView>(
        activity ? "/api/session/activity" : "/api/session",
        activity && session
          ? {
              method: "POST",
              headers: { "X-CSRF-Token": session.csrf },
              signal,
            }
          : { signal }
      )
      if (current.signal.aborted) return
      const idle = Date.parse(view.expiresAt)
      const absolute = Date.parse(view.absoluteExpiresAt)
      const budget = Math.min(idle, absolute) - Date.parse(view.serverTime)
      if (!view.csrf || !view.actor?.memberId || !Number.isFinite(budget))
        return failed()
      if (previousCSRF && previousCSRF !== view.csrf) {
        clear()
        render({ status: "checking" })
        window.location.replace("/")
        return
      }
      remaining = () => budget - elapsed()
      sinceCheck = elapsed
      if (remaining() <= 0) {
        // A delayed success cannot unlock a page past its deadline.
        shield()
        window.clearTimeout(timer)
        timer = window.setTimeout(() => void inspect(), 250)
        return
      }
      if (!session) {
        session = bind(view)
        if (!previousCSRF) channel.postMessage("check")
        previousCSRF = view.csrf
      }
      warning =
        remaining() <= warningWindow
          ? idle < absolute
            ? "idle"
            : "absolute"
          : undefined
      if (document.hidden) shield()
      else reveal()
      render({
        status: "active",
        session,
        warning,
        continueSession: () => inspect(true),
      })
      if (activity) channel.postMessage("activity")
      schedule()
    } catch (error) {
      if (current.signal.aborted) return
      if (
        error instanceof RequestError &&
        error.status === 401 &&
        error.code === "sign_in_required"
      )
        signedOut(logout)
      else if (
        activity &&
        error instanceof RequestError &&
        error.code === "invalid_csrf"
      ) {
        shield()
        void inspect()
      } else failed()
    } finally {
      if (check === current) check = undefined
    }
  }

  function resume() {
    if (document.hidden) {
      shield()
      return
    }
    if (unavailable) return
    if (needsCheck()) shield()
    void inspect()
  }

  function activity(event: Event) {
    if (!session || !event.isTrusted || document.hidden) return
    if (document.body.inert || needsCheck()) {
      event.preventDefault()
      event.stopImmediatePropagation()
      shield()
      if (!check) void inspect()
      return
    }
    if (warning === "absolute" || performance.now() < nextActivity) return
    if (
      event.target instanceof Element &&
      event.target.closest("[data-session-warning]")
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
  for (const event of ["click", "input", "keydown"]) {
    window.addEventListener(event, activity, { ...options, capture: true })
  }
  window.addEventListener("focus", resume, options)
  window.addEventListener("pagehide", shield, options)
  window.addEventListener("pageshow", resume, options)
  document.addEventListener("visibilitychange", resume, options)
  window.addEventListener("offline", failed, options)
  channel.onmessage = ({ data }) => {
    if (unavailable) return
    if (data === "activity" && (!warning || document.hidden)) return
    if (data !== "activity") shield()
    void inspect(false, data === "logout")
  }
  void inspect()
  return () => {
    listeners.abort()
    channel.close()
    clear()
  }
}

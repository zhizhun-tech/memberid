import { RequestError } from "./request-error.ts"

export type Challenge = {
  state: string
  authorizationUrl: string
}

export type PendingAction = Challenge & {
  label: string
  target: string
  csrf: string
  finish: (confirmed: boolean) => void
}

export const confirmationEvent = "memberid-confirmation"

export function describeAction(path: string, init: RequestInit) {
  const segments = path.split("/")
  const target = segments.at(-2)!
  if (path.endsWith("/administrator"))
    return {
      label: JSON.parse(String(init.body)).enabled
        ? "授予管理角色"
        : "撤销管理角色",
      target,
    }
  if (path.endsWith("/password/reset"))
    return { label: "重置成员密码", target: segments.at(-3)! }
  if (path.endsWith("/password")) return { label: "生成成员密码", target }
  if (path.endsWith("/rotate-secret"))
    return { label: "轮换客户端密钥", target }
  if (path.includes("/providers/")) {
    if (init.method === "POST")
      return {
        label: "添加身份源",
        target: JSON.parse(String(init.body)).displayName,
      }
    return {
      label: init.method === "DELETE" ? "删除身份源" : "修改身份源",
      target: segments.at(-1)!,
    }
  }
  return { label: "提交变更", target: path }
}

// The pending form exists only in this request's closure. A callback can
// change the dialog state, but only the original tab can submit the action.
export async function confirmAction(
  path: string,
  init: RequestInit,
  challenge: Challenge
) {
  const headers = new Headers(init.headers)
  const csrf = headers.get("X-CSRF-Token")!
  const confirmed = await new Promise<boolean>((finish) => {
    const event = new CustomEvent<PendingAction>(confirmationEvent, {
      cancelable: true,
      detail: { ...challenge, ...describeAction(path, init), csrf, finish },
    })
    if (window.dispatchEvent(event)) finish(false)
  })
  if (!confirmed) {
    await fetch("/api/cancel-confirmation", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ state: challenge.state }),
      keepalive: true,
    }).catch(() => {})
    throw new RequestError(409, "操作已取消。", "confirmation_cancelled")
  }
  init.signal?.throwIfAborted()
  headers.set("X-Console-Confirmation", challenge.state)
  return { ...init, headers }
}

export function notifyInitiator(fragment: string) {
  const result = /^#(verified|failed)\.(confirm\.[A-Za-z0-9_-]{43})$/.exec(
    fragment
  )
  if (!result) return false
  const channel = new BroadcastChannel(result[2])
  channel.postMessage(result[1])
  channel.close()
  return result[1] === "verified"
}

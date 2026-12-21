import type { Models } from "./transport.ts"

export function selectedGrantReviews(rows: Models["ServiceGrantBatchRow"][], selected: string[]) {
  const expected: Record<string, string> = {}
  for (const row of rows) {
    if (row.status === "ready" && row.review && selected.includes(row.clientId)) {
      expected[row.clientId] = row.review
    }
  }
  return expected
}

export function reviewsStillCurrent(rows: Models["ServiceGrantBatchRow"][], expected: Record<string, string>) {
  return Object.entries(expected).every(([clientId, review]) =>
    rows.some((row) => row.clientId === clientId && row.status === "ready" && row.review === review)
  )
}

export const statuses = {
  active: "正常", suspended: "已暂停", retired: "已退役", disabled: "已停用",
  pending: "待激活", activated: "已激活", cancelled: "已取消", expired: "已过期",
  locked: "已锁定", overlap: "轮换过渡中", compromised: "已泄露",
}

export function usable(route: Models["ServiceRoute"]) {
  return route.enabled && (route.credential === "secret" || route.credential === "key")
}

export function routeStatus(route: Models["ServiceRoute"]) {
  if (!route.enabled) return route.bindingId ? "托管未生效" : "未启用"
  if (route.credential === "missing") return "未登记公钥"
  if (route.credential === "expired") return "无有效密钥"
  return route.permissions.length ? "已授权" : "待批准 API 权限"
}

export function keyActions(item: Models["ServiceKeyReview"]) {
  const active = item.keys.find((k) => k.status === "active")
  const overlap = item.keys.find((k) => k.status === "overlap")
  return {
    add: item.available && !overlap,
    stage: !!active,
    cancel: item.available && overlap ? active?.id : undefined,
  }
}

// Review the public key before sending it. Never forward a private PEM block.
export async function fingerprint(publicKey: string) {
  const body = /^-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----$/.exec(publicKey.trim())
  if (!body) return
  try {
    const der = Uint8Array.from(atob(body[1]), (c) => c.charCodeAt(0))
    const key = await crypto.subtle.importKey("spki", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"])
    const canonical = await crypto.subtle.exportKey("spki", key)
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", canonical))
    return btoa(String.fromCharCode(...digest)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")
  } catch {
    return
  }
}

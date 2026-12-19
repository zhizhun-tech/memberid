import createClient from "openapi-fetch"
import type { components, paths } from "../../contracts/generated/bff.js"

export type Session = components["schemas"]["Session"]

export function browserAPI() {
  const origin = window.location.origin
  const client = createClient<paths>({
    baseUrl: origin,
    mode: "same-origin",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  })

  // The user agent supplies the actual Origin on same-origin POSTs.
  function writeHeaders(csrf: string) {
    return { header: { Origin: origin, "X-CSRF-Token": csrf } }
  }

  return {
    session(csrf: string | undefined, signal: AbortSignal) {
      return client.GET("/bff/v1/session", {
        params: { header: csrf ? { "X-CSRF-Token": csrf } : {} },
        signal,
      })
    },
    activity(csrf: string, signal: AbortSignal) {
      return client.POST("/bff/v1/session/activity", { params: writeHeaders(csrf), signal })
    },
    logout(csrf: string, signal: AbortSignal) {
      return client.POST("/bff/v1/logout", { params: writeHeaders(csrf), signal })
    },
  }
}

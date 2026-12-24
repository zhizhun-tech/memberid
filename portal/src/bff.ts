import createClient from "openapi-fetch"
import type { components, paths } from "../../contracts/generated/bff.js"

export type Session = components["schemas"]["Session"]
export type Accounts = components["schemas"]["PortalAccounts"]
export type Identity = components["schemas"]["Identity"]
export type Problem = components["schemas"]["Problem"]
export type AdministratorTarget = components["schemas"]["AdministratorTarget"]
export type MemberPath = Pick<AdministratorTarget, "memberId" | "organizationId">
export type Confirmation = { state?: string; impact?: string }
const assignment = "/bff/v1/organizations/{organizationId}/members/{memberId}/administrator"

export function browserClient() {
  const client = createClient<paths>({
    baseUrl: window.location.origin,
    mode: "same-origin",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  })
  // A missed tab notification can surface first on any protected operation.
  // Only the session gate can replace a workspace. Never repeat the operation.
  client.use({
    async onResponse({ response, schemaPath, request }) {
      if (
        schemaPath.startsWith("/bff/v1/session") ||
        schemaPath === "/bff/v1/logout" ||
        schemaPath === "/bff/v1/accounts" ||
        request.signal.aborted
      )
        return
      if (response.status !== 401 && response.status !== 403) return
      const problem = await response.clone().json().catch(() => null)
      if (problem?.code === "sign_in_required" || problem?.code === "invalid_csrf")
        window.dispatchEvent(new Event("memberid-check"))
    },
  })
  return client
}

export function browserAPI() {
  const origin = window.location.origin
  const client = browserClient()

  // The user agent supplies the actual Origin on same-origin writes.
  function writeHeaders(csrf: string) {
    return { header: { Origin: origin, "X-CSRF-Token": csrf } }
  }

  return {
    administrator(csrf: string, signal: AbortSignal, path: MemberPath) {
      return client.GET(assignment, { params: { header: { "X-CSRF-Token": csrf }, path }, signal })
    },
    async assign(
      csrf: string,
      signal: AbortSignal,
      path: MemberPath,
      enabled: boolean,
      confirmation: Confirmation
    ) {
      const { data, error } = await client.PUT(assignment, {
        params: {
          header: {
            ...writeHeaders(csrf).header,
            "X-Portal-Confirmation": confirmation.state,
            "MemberID-Confirm-Impact": confirmation.impact,
          },
          path,
        },
        signal,
        body: { enabled },
      })
      if (!error && data?.enabled !== enabled) throw new Error("Unconfirmed assignment")
      return error
    },
    cancelConfirmation(csrf: string, signal: AbortSignal, state: string) {
      return client.POST("/bff/v1/cancel-confirmation", {
        params: writeHeaders(csrf),
        signal,
        body: { state },
      })
    },
    accounts(signal: AbortSignal) {
      return client.GET("/bff/v1/accounts", { signal })
    },
    activate(csrf: string, signal: AbortSignal, memberId: string) {
      return client.POST("/bff/v1/accounts/switch", {
        params: writeHeaders(csrf),
        signal,
        body: { memberId },
      })
    },
    identities(csrf: string, signal: AbortSignal, after?: string) {
      return client.GET("/bff/v1/identities", {
        params: { header: { "X-CSRF-Token": csrf }, query: { after } },
        signal,
      })
    },
    switchIdentity(csrf: string, signal: AbortSignal, memberId: string) {
      return client.POST("/bff/v1/identity-switch", {
        params: writeHeaders(csrf),
        signal,
        body: { memberId },
      })
    },
    link(csrf: string, signal: AbortSignal) {
      return client.POST("/bff/v1/account-link", { params: writeHeaders(csrf), signal })
    },
    complete(csrf: string, signal: AbortSignal, state: string) {
      return client.POST("/bff/v1/complete", {
        params: writeHeaders(csrf),
        signal,
        body: { state },
      })
    },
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

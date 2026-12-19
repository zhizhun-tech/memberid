# Admin Portal browser backend

The optional `memberid-admin-portal-bff` executable provides sign-in, session
checks, foreground renewal and local logout. The static Admin Portal and
additional workflows have separate delivery steps. The existing
[console](console.md) remains available during the transition. Do not mount
its handlers or reuse its cookie or profile-only grant in the BFF.

## Installation

1. Set up [BFF storage](portal-storage.md) with its own PostgreSQL database,
   runtime login and protected directory. Make that directory available to
   the BFF alone. Use a single client and issuer per BFF database. Supply
   `MEMBERID_BFF_DATABASE_URL` for the runtime login. Keep installation
   credentials, core database access and issuer signing keys out of this
   process.
2. Use the protected [web client registration](operations.md) with
   `--resource https://id.example.test/management`,
   `--redirect https://admin.example.test/auth/callback` and
   `--session-refresh`. Transfer the resulting one-time secret to
   `client-secret` in the BFF directory. Restrict it to the service account
   (mode 0600 or equivalent). Never pass this secret through the browser.
   Repeating registration checks for drift. Registration alone grants no
   administrator role.
3. Put `portal.json` beside `portal-store.json`. All three origins must be
   distinct HTTPS origins without a trailing slash. The management origin
   selects the [SDK](api-contracts.md#internal-go-management-sdk) destination.
   The management audience is derived from the issuer. The issuer must
   publish its authorization, token, revocation and key endpoints on its
   own origin. The system trust store is used by default. For private PKI,
   install `ca.pem` containing trusted roots for both upstreams.

```json
{
  "origin": "https://admin.example.test",
  "issuer": "https://id.example.test",
  "clientId": "11111111-1111-4111-8111-111111111111",
  "managementOrigin": "https://management.example.test",
  "documentation": false
}
```

Run from the root using the [contract toolchain](api-contracts.md).

```sh
npm --prefix contracts ci --ignore-scripts
npm --prefix contracts run assets
go generate ./internal/contracts
go build -o .local/ ./cmd/memberid-admin-portal-bff
.local/memberid-admin-portal-bff --directory /etc/memberid-portal --listen 127.0.0.1:8083
```

Route `/auth/*` and `/bff/v1/*` to this listener before any static fallback.
Terminate TLS at the portal origin and preserve its Host header. Restrict
the upstream network and disable caching, cross-origin access, credential
logging and callback query logging at the proxy. The BFF ignores forwarded
host headers. Keep `--allow-private-listen` for an isolated upstream.
Configure every replica with the same registration, configuration, keys
and BFF database. Verify a sign-in and a live session read before enabling
traffic. Key rotation and registration are operator actions.

## Browser requests

* Navigate to `GET /auth/login?returnTo=%2Fpeople` with a local path. The
  issuer receives S256 PKCE, a nonce, state, `max_age=14400`, the management
  resource and `openid memberid.management`. A separate Secure HttpOnly Lax
  cookie correlates the top-level GET callback for twelve minutes. Only
  the bound browser can consume the transaction, once. The BFF authenticates
  with `client_secret_basic` and checks the signed ID Token, access-token
  binding, original authentication and live `GET /api/v1/me` before setting
  a Secure HttpOnly Strict `__Host-memberid-admin` cookie. Navigations
  finish on the clean local path or `/?loginError=...` with a fixed error
  code. A login error cannot confirm a session.
* Bootstrap a new view with `GET /bff/v1/session`. Keep `csrf` in memory.
  Send it as `X-CSRF-Token` on subsequent reads and all writes. An old tab
  must discard protected data on `invalid_csrf`. POST also requires the
  exact portal Origin. Application requests never supply Authorization.
  The BFF calls only explicitly registered SDK methods. There is no generic
  proxy or application-only fallback. Use `X-Request-ID` for correlation.
* Call `POST /bff/v1/session/activity` with no body only for actual foreground
  use. A session read checks live authority without rotating or extending
  any deadline. On `401 activity_required` an active tab with a CSRF value
  may report activity. Otherwise authorize again. Both operations return
  server time and deadlines capped by the current grant and sign-in. Idle
  time is four hours. The absolute limit is 24 hours from original
  authentication. Only the replica holding the durable refresh claim can
  send the token. Ambiguous completion requires a new authorization. No
  request retries an uncertain exchange.
* Hide protected state on denial or outage. `401 sign_in_required` needs a
  new login. A `403 forbidden` indicates loss of permission. A `503` allows
  another read when the dependency is available. Never replay a mutation.
* `POST /bff/v1/logout` takes no body. A 204 confirms local logout even if
  management access was withdrawn or the issuer is unavailable. The local
  store must be available. The BFF queues encrypted revocation of this grant
  only, retries on startup and every 15 seconds and expires the work by
  the session's absolute deadline. Other grants and issuer SSO remain
  independent. Recovery from a snapshot requires [fresh sign-in](portal-storage.md#recover-to-new-destinations).

Set `documentation` to true to mount the [OpenAPI document](../internal/contracts/bff.json)
at `/bff/v1/docs/openapi.json` and read-only Swagger UI at `/bff/v1/docs/`.
All assets require an active session and the same live administrator check.
Documentation reads never extend a session.

## Optional back-channel logout

Set `"backchannelLogout": true` in `portal.json` on every replica. At
initial web client registration, include
`--backchannel-logout-uri https://admin.example.test/auth/backchannel-logout`.
Use the actual portal origin and an exact path without query parameters.
Arrange HTTPS reachability under the issuer's [outbound policy](oidc.md#back-channel-logout).
The endpoint returns 404 by default. Local sign-out and live management
checks work independently of delivery.

Forward the issuer's form POST without browser authentication. Exclude
the body from logs. A single `logout_token` must match the [MemberID
profile](oidc.md#match-and-invalidate-a-session). The BFF checks the
signature with the configured issuer's discovered keys. Uncached key
lookups for logout are limited to one per second per replica. Keep clocks
synchronized. Invalid requests return 400 and temporary key or database
outages return 503 for retry.

A 200 acknowledges the event, including repeat deliveries. The BFF stores
only hashes for the issuer, client and event ID and for the issuer, client,
subject and session ID binding. It deletes matching sessions in the same
transaction. The receipt blocks delayed callbacks for twelve minutes and
through token expiry. Other devices and newer sign-ins retain their own
sessions. The next local check with a terminated cookie requires login.

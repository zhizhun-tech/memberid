# Admin Portal browser backend

The optional `memberid-admin-portal-bff` executable provides sign-in, session
checks, foreground renewal and local logout. Serve the [static Admin Portal](admin-portal.md)
at the same HTTPS origin. Obtain fresh authorization. Never reuse
a retired console cookie or profile-only grant in the BFF.

## Installation

1. Set up [BFF storage](portal-storage.md) with its own PostgreSQL database,
   runtime login and protected directory. Make that directory available to
   the BFF alone. Use a single client and issuer per BFF database. Supply
   `MEMBERID_BFF_DATABASE_URL` for the runtime login. Keep installation
   credentials, core database access and issuer signing keys out of this
   process.
2. Use the protected [web client registration](operations.md) with
   `--resource https://id.example.test/management`,
   `--portal-origin https://admin.example.test` and
   `--refresh`. Transfer the resulting one-time secret to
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
  "backchannelLogout": true,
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
  resource and `openid memberid.management offline_access`. The first login needs offline approval. A separate Secure HttpOnly Lax
  [cookie](../internal/portalbff/login.go#L31-L36) correlates the top-level GET callback
  for [30 minutes by default](login-timeouts.md). Only the bound browser can consume the transaction, once. The BFF authenticates
  with `client_secret_basic` and checks the signed ID Token, access-token
  binding, original authentication and live `GET /api/v1/me` before setting
  a Secure HttpOnly Strict `__Host-memberid-admin` cookie. Navigations
  finish on the clean local path or `/?loginError=...` with a fixed error
  code. A login error cannot confirm a session.
* To add an account, navigate to `/auth/login?add=1` at the portal origin.
  The authorization request asks for account selection. The same OIDC and
  management checks apply. Independent administrators need no common
  phone or shared issuer session. A successful login preserves a different
  active account. Signing in again as the same issuer and subject replaces
  only that grant. When there is no active account, an explicit login can
  establish one. A failed callback leaves existing grants alone.
* Bootstrap a new view with `GET /bff/v1/session`. Keep `csrf` in memory.
  Send it as `X-CSRF-Token` on subsequent reads and all writes. An old tab
  must discard protected data on `invalid_csrf`. POST also requires the
  exact portal Origin. Application requests never supply Authorization.
  The BFF calls only explicitly registered SDK methods. There is no generic
  proxy or application-only fallback. Use `X-Request-ID` for correlation.
* On a request with the original CSRF header, the BFF checks the issuer's
  actual access token expiry before calling management. When five minutes
  or less remain, including after expiry, it can silently renew. This
  includes [event-driven session checks](admin-portal.md#session-behavior).
  A cookie alone cannot start renewal. A new view needs authorization
  when the stored access token has expired. Use a short token until expiry
  if it already covers the hard deadline or was issued for at most five
  minutes. The renewal window never triggers a session warning or a
  scheduled request. Background work cleans up expired records and
  retries pending revocations.
* Call `POST /bff/v1/session/activity` with no body only for actual foreground
  use. Session reads and activity reports return server time and deadlines
  capped by the current grant and sign-in. Idle time is four hours.
  The absolute limit is 24 hours from original
  authentication. Renewal alone advances neither local deadline.
* Replicas [coordinate one exchange](portal-storage.md). If the result is
  uncertain, use the latest saved access token only after live validation.
  When it expires a later bound request can try the saved refresh token.
  A confirmed grant denial ends the session. Never replay a business
  request or trigger renewal on an HTTP 401 or 403.
* Hide protected state on denial or outage. `401 sign_in_required` needs a
  new login or an explicit switch to a valid saved account. A `403 forbidden` indicates loss of permission. A `503` allows
  another read when the dependency is available. Never replay a mutation.
* `POST /bff/v1/logout` takes no body. A 204 confirms local logout even if
  management access was withdrawn or the issuer is unavailable. The local
  store must be available. The BFF queues encrypted revocation of this grant
  only and retries on startup and every 15 seconds. The same transaction
  protects the revocation credential on local expiry, replacement and
  verified back-channel logout. Cleanup runs without browser traffic.
  Failed or denied logins queue any unused grant. Work expires 90 days
  after queueing or is removed on acknowledgement. Failed delivery leaves
  upstream authority in place until revocation or expiry. Other grants and issuer SSO remain
  independent. Recovery from a snapshot requires [fresh sign-in](portal-storage.md#recover-to-new-destinations).

Set `documentation` to true to mount the [OpenAPI document](../internal/contracts/bff.json)
at `/bff/v1/docs/openapi.json` and read-only Swagger UI at `/bff/v1/docs/`.
All assets require an active session and the same live administrator check.
Documentation reads never extend a session.

## Changing identity and opening personal settings

### Saved portal accounts

`GET /bff/v1/accounts` lists the portal accounts in the current browser
and returns a switch-only CSRF value. It requires the Strict cookie and
accepts only the portal Origin when supplied. It never reads issuer
cookies, extends idle time or starts a refresh. The BFF checks available
bearers using the management API and omits denied accounts. The list includes
`organizationName` when the live check supplies it. A saved grant whose bearer
needs renewal or is rotating has `needsCheck` set. In that case the Member
name comes from the last login and the organization is identified by ID.

To switch, send `{"memberId":"…"}` to `POST /bff/v1/accounts/switch` with
the exact Origin and the list's `csrf` in `X-CSRF-Token`. Only this
foreground selection can renew a saved target. The BFF verifies its
current administrator, organization and grant before committing. A 204
means all tabs now share that selection. Reload the session before any
business request. An old form, review or switch cannot follow a change
of account, even when the user switches back. Operations accepted before
a switch keep the original bearer and audit actor.

Local logout, grant expiry and back-channel logout remove only affected
access. Another saved account requires an explicit switch. The list
remains available with no active account while other grants remain.

### Shared phone and personal settings

* Send the original view's CSRF header to `GET /bff/v1/identities`. Continue
  with `after` from `nextAfter`. The [management service](management-api.md)
  supplies eligible Member IDs, organizations, names and roles. It requires a
  common verified phone factor and eligible administrator assignments.
* Send `{"memberId":"…"}` to `POST /bff/v1/identity-switch` and navigate
  to the returned `authorizationUrl`. The BFF checks the selection and sends
  `login_hint` and `memberid_organization` with the four-hour limit and
  `offline_access`. The selected Member may need to approve access.
  A different underlying sign-in cannot replace the original session.
* `POST /bff/v1/account-link` accepts no body. It requests `prompt=login`
  and `max_age=300` for the signed-in Member. One-off actions and write reviews
  omit `offline_access`, receive no RT and never create a renewable session. The signed authentication
  must be at least as recent as the request and under five minutes old.

Each flow has a separate Lax cookie and encrypted transaction with the same [callback timeout](login-timeouts.md).
Its binding is derived from the Strict cookie and the transaction's random
state. The cross-site callback stages a code once, encrypted with the original
deadline. It redirects to the portal with a local reference in the fragment.
The browser immediately removes the fragment and sends the reference as
`{"state":"…"}` to `POST /bff/v1/complete` with the Strict cookie, exact Origin
and CSRF header. The BFF checks the original session, consumes the code once,
then verifies the returned Member and organization through OIDC and `/me`.
Start over on interruption. No code or token is sent to the static app.

The shared-phone flow requires a successful management identity-switch check using the
target bearer and original grant reference. The management service checks
the same client, current grants, phone factor and SSO session. A single BFF
transaction keeps the source account, caps the new session at the
source absolute limit and checks logout receipts. A failed insert
leaves the original selection unchanged. Success rotates CSRF and returns
`/` as the destination.

Personal settings instead return the configured issuer's `/account` page
for the same Member. The BFF queues the unused new grant for revocation and
leaves the portal session unchanged. The issuer independently checks fresh
SSO, the binding and the proof for each new login method.

## Organization and Member operations

The [browser contract](../internal/contracts/bff.json) lists each allowed
operation. The [mapping](../internal/portalbff/people.go) uses the SDK's
typed calls. Organization settings, Member lists and Member details select
the login slug, administrator assignments and full detail respectively.
The browser cannot override the selected view. The SDK supplies a management
bearer and the BFF's request ID. Never send a bearer from the browser.

All reads require the session CSRF value. Writes additionally require the
portal Origin and follow the review rules below. A successful submission
returns 200 with its result, including enrollment receipts or one-time
credentials when applicable. Do not cache, log or persist these responses.
Read paging follows the management cursor. Limits and business decisions
are enforced by management.

The [Member access routes](../internal/portalbff/member_access.go) include
factor lookup, binding changes and eligibility, lifecycle review, update
receipts, sign-in diagnostics and grant evidence. Eligibility queries and
lifecycle previews use POST and require the same Origin and CSRF checks
as writes. A successful binding revocation returns an empty JSON object.
Only a checked scope report includes resources. A missing or unreadable
report must never appear as an empty list of granted scopes.

The [roster routes](../internal/portalbff/groups.go) carry group revisions,
deletion impact, removal reviews and transfer reviews to their individual
SDK methods. A preview is a POST and never modifies a roster. Management
revalidates each reviewed effect when the Member confirms the change.
The [history routes](../internal/portalbff/history.go) expose only reads.
Management history uses the last numeric event ID as an exclusive boundary.
Authentication history uses the opaque cursor returned by the selected
organization or platform endpoint. The BFF never falls back to global
detail for a missing event.

The [provider routes](../internal/portalbff/providers.go) separate credential
and directory checks. The provider list returns callback metadata and
settings. Stored secrets are never returned. Deletion requires the preview's
`MemberID-Confirm-Impact` header and the reviewed revision and counts.
On a conflict, discard the preview and read the impact again. The single
DingTalk credential endpoint retains its own narrower input shape.

The [employee routes](../internal/portalbff/employees.go) expose the
organization's visible sources together or by platform. Search and
verification use same-origin POSTs with CSRF protection. The BFF passes
typed selections, evidence and confirmations through the corresponding
DingTalk or Feishu SDK method. The management service owns source access,
employee verification, username decisions and creation. Keep these
opaque values in memory and exclude them from logs.

The [employee picker](admin-portal.md#employee-import) uses the reviewed
batch protocol even for one employee. The separate single preview and
provision routes also map to their management counterparts. Direct
provisioning checks the current state without binding a prior preview,
so the picker never falls back to it. A changed review requires a new
decision. A provider problem can include the operation and opaque request
reference for support. Raw upstream errors stay out of browser responses.

## Application operations

The [application screens](admin-portal.md#manage-applications) call the
explicit operations in the [browser contract](../internal/contracts/bff.json).
Registration, audience, status and private logout operations use the same
method and suffix as management with `/bff/v1` replacing `/api/v1`. The
SDK supplies the signed-in Member's token only to management. The BFF checks
identifiers, browser headers and allowed fields and binds the exact JSON
bytes to confirmation before submitting a typed change. It returns only
the owner's ID and display name from organization records. No client secret
is stored or returned on a later read.

OIDC application use, sign-in defaults, authentication, Member admission and
group visibility follow the same path mapping. The consumer looks up one
published registration by client ID, without the owner's edit privileges.
The BFF sends the reviewed revision and activation ID for admission and
visibility updates, including an empty activation ID for an owned use.
An enrollment never supplies a directory grant.

SAML management uses the same mapping for issuer metadata, registrations,
uses, authentication, admission and enrolled Member NameIDs. A successful
create returns the typed registration with status 200 to the browser. The
management endpoint returns 201. Only the management service resolves
metadata. No user-controlled retrieval URL reaches the BFF.

Resource, verifier, access and delegation operations
also follow this mapping. The BFF preserves the opaque management review
and sends the exact selected client and API identifiers. Eligibility
preview is a read-only POST with the proposed change. The portal never
replays a write after a lost response. Verifier and delegation credentials
are shown once in the response to the issuing administrator and are absent
from later reads.

The application identity routes distinguish administrator assignment,
bulk provisioning and per-provider direct access. The caller remains a
Member using the management API, including when a platform administrator
acts in another organization.

Both [directory grant views](admin-portal.md#directory-grants) use the
four [management operations](management-api.md#directory-grants-under-apiv1)
with the same suffix under `/bff/v1/organizations/{organizationId}/directory-grants`.
The BFF forwards the selected list filters and exclusive cursor. The browser
supplies reviewed revisions and any required first-enrollment reference.
Decode each migration decision as its own closed request shape. The BFF
cannot enroll a consumer by resolving a grant on its own. Only management
checks the administrator, current relationship and scope and records the
decision.

## Sensitive changes

For administrator assignments use `GET` and `PUT` at
`/bff/v1/organizations/{organizationId}/members/{memberId}/administrator`.
Send the session CSRF header on both and the exact portal Origin on writes.
GET returns the two IDs, display name and current assignment from the
management SDK. PUT takes `{"enabled":true}` or `{"enabled":false}`.

When the [management service challenges a write](management-api.md#recent-authentication),
the BFF responds with 401, `insufficient_user_authentication` and
`verification`. Open its `authorizationUrl` in another tab. The BFF requests
`prompt=login`, `max_age=300` and the original Member. The same
[action handoff](#changing-identity-and-opening-personal-settings) consumes
the code once. Completion requires an unchanged initiating session, the same
Member and organization, authentication since the challenge started and a
live management grant less than five minutes from authentication.

The completion tab signals readiness without sending credentials or form
data. The original tab re-reads the target and presents the change for review.
Only after explicit confirmation send the exact operation with
`X-Portal-Confirmation` set to `verification.state`. A separate 409
`administrator_impact_required` needs explicit review of the returned
impact before including its confirmation in `MemberID-Confirm-Impact`.
After other conflicts reload the target. Never replay a write automatically.

The encrypted login record binds the session, actor, method, request URI,
impact header and exact body through a keyed digest. The form stays in the
original tab. The fresh grant is encrypted for one submission, bounded by
the original transaction and five-minute deadline. It cannot renew or
extend the browser session. A submission consumes the reference even if the
body changed or the operation fails. Both grants and current authority are
checked again. A new sensitive change can require another sign-in.

Cancel with `POST /bff/v1/cancel-confirmation` and the same `{"state":"…"}`
as completion. Cancellation and completion serialize across replicas, so a
late response cannot revive a discarded operation. Unused verification
grants enter the encrypted revocation queue after use, cancellation or expiry.
Omit confirmation headers, sign-in URLs, bodies and callback queries from logs.

## Back-channel logout

Portal registration with `--portal-origin` and the BFF receiver both default
to signed, session-specific logout. The BFF now treats an omitted
`backchannelLogout` as true. To opt out, register with
`--portal-backchannel-logout=false` and set `"backchannelLogout": false`
on all replicas. Other web clients continue to choose their own endpoints.

### Verify the installation

1. Repeat [registration](operations.md#register-clients-by-stable-reference)
   with the same reference and intended settings. Expect `unchanged` and the
   client ID in `portal.json`. Check the exact HTTPS login and logout URLs,
   session ID requirement and refresh permission. A destination mismatch or
   missing setting reports `backchannelLogout` drift. This checks only the issuer.
2. Check DNS, routing and certificate trust from each issuer delivery network.
   Use the portal's normal HTTPS hostname and port, even with split DNS.
   Verify the gateway forwards form POSTs with the original Host to each BFF.
   With no cookies, credentials or redirects, probe the receiver with an empty
   form. The probe cannot end a session.

   ```sh
   curl --noproxy '*' -i --data '' https://admin.example.test/auth/backchannel-logout
   ```

   | Registration | Expected BFF reply | If the reply differs |
   | --- | --- | --- |
   | Session logout enabled | 400 with `invalid_request` and `Cache-Control: no-store` | 404 indicates a disabled receiver or incorrect route. Check the BFF request ID and every replica. |
   | Explicitly disabled | BFF 404 | 400 with `invalid_request` indicates an enabled receiver without a matching registration. |

   A redirect, login page or static 200 is a routing error. A probe does
   not test the issuer's outbound policy or validate a signature.
3. For an internal gateway, review an installation-wide
   [private destination rule](management-api.md#private-logout-destinations)
   for only the exact hostname, effective port and actual gateway address.
   Check all resolved addresses and review the rule before changing gateways.
   Other clients using that destination share the exception. Registration
   adds no exception. Keep certificate and hostname validation enabled.
   Loopback is always blocked.
4. Sign in afresh, then end that sign-in at the issuer. Check delivery
   acknowledgement and the next protected portal request (401). Confirm a
   second device stays signed in and an unrelated offline grant still works.
   Check portal grant revocation after any queued work drains. Never record
   cookies or tokens. An unattended tab may display previously loaded data
   until its next event or local expiry.

If the issuer reports `policyDenied`, check its DNS view and the precise
destination rule. For `transport`, check reachability and certificate trust.
For HTTP 404, review the path, gateway and receiver. See [retry limits](oidc.md#back-channel-logout).
Issuer sign-out can succeed while the local portal session remains active.

### Replace a protected registration

An existing protected client cannot acquire a different destination in place.
Follow the [coordinated upgrade](database-upgrades.md). Inventory the old
client, back up both databases and prepare a fresh reference, secret and
matching BFF settings. Test the replacement in isolation with a separate
BFF store. Require fresh authorization with approved `offline_access` and
verify logout for the new `sid`. Old grants have no new session association.
Drain the old portal, retire affected local sessions and confirm queued
revocations with the old client before retiring its credentials. Switch
all replicas together. Keep the two client IDs out of the same BFF store.

### Receiver behavior

Forward the issuer's form POST without browser authentication. Exclude
the body from logs. A single `logout_token` must match the [MemberID
profile](oidc.md#match-and-invalidate-a-session). The BFF checks the
signature with the configured issuer's discovered keys. Uncached key
lookups for logout are limited to one per second per replica. Keep clocks
synchronized. Invalid requests return 400 and temporary key or database
outages return 503 for retry.

A 200 acknowledges the event, including repeat deliveries. The BFF stores
only hashes for the issuer, client and event ID and for the issuer, client,
subject and session ID binding. It deletes matching sessions and queues revocation of each
portal grant in the same transaction. An undelivered notification leaves
local sessions and independent offline grants active until another limit
or explicit revocation applies. The receipt blocks delayed callbacks for the maximum one-hour login window and
through token expiry. Other devices and newer sign-ins retain their own
sessions. The next local check with a terminated cookie requires login.

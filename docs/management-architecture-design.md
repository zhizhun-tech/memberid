# MemberID management architecture

**Design proposal · implementation and deployment pending.** This is a target for the
[management API](management-api.md), [Admin Portal](console.md), and
[directory access](directory-access-design.md) work. The current operating guides
remain authoritative for installed versions. Names and routes below describe the
proposed release. No compatibility aliases are planned.

## What users should be able to do

An operator can run MemberID without a portal. An administrator can use the
official Admin Portal, a workstation CLI, or a separately registered customer
backend. Given the same Member, target, request and authorization conditions,
all three get the same decision and change history. A directory integration
can resolve a Member's name without reaching management or signing in a Member.

Today the [console setup](../internal/console/setup.go) already registers an
OIDC relying party. It requests `openid profile`, opens the core store and
instantiates management services. The [remote CLI](administration.md#remote-management-cli)
already calls a bearer API. The transition moves all interactive administration
through that API and keeps session handling in the relying party.

## Runtime and data ownership

| Deliverable | Responsibility | Access |
| --- | --- | --- |
| `memberid-identity` | Sign-in, account self-service, OIDC, OAuth, SAML and read-only SCIM | Core database, issuer signing keys and identity integrations |
| `memberid-management` | Versioned management API, policy decisions, previews, writes and audit | Core database, public verification keys and required management integrations |
| `memberid-admin-portal-bff` | Confidential OIDC client, browser session, typed mapping to management operations | BFF database, its client secret, session encryption keys, issuer and management HTTPS endpoints |
| `memberid-admin-portal` | Static browser build | Same-origin BFF only for application data. Top-level browser navigation to the issuer for authentication |
| `memberid` | Management CLI for workstations | Public OIDC client, issuer and management HTTPS endpoints |
| `memberid-operator` | Installation setup, local recovery, client registration, database checks and upgrades | Protected installation access scoped to the selected task and database |
| Internal Go Management SDK | Typed transport, pagination, challenges and errors for the BFF and management CLI | No independent credentials, database or process |

Build each deployable separately in the same repository and release them at
one version. Three long-running backends suffice for the complete portal.
Static hosting can use the existing reverse proxy. Neither the SDK nor Swagger
UI needs a service. Keep the Go SDK internal until a separate public support
decision. Customer software can use the documented HTTP contract directly.

Identity and management share authoritative core transactions. This keeps
revocation and administration consistent without a replicated permissions
store. Give their processes separate runtime roles with only the required
grants. Split management configuration from issuer private key loading.
Use a distinct BFF database, role, migration owner and backup set on the same
PostgreSQL installation if desired. Deny cross-database access, including
inherited public privileges. Never distribute the core installation directory
to the BFF. Test both directions of isolation.

## Addresses and trust

| Example address | Route at ingress | Credential |
| --- | --- | --- |
| `https://id.example.test` | Identity and discovery, including `/scim/v2` | Protocol-specific. Directory reads require a SCIM access token |
| `https://management.example.test/api/v1` | Management service only | Management access token |
| `https://admin.example.test/` | Static Admin Portal | No embedded credentials |
| `https://admin.example.test/auth/*` and `/bff/v1/*` | Admin Portal BFF, before static fallback | OIDC transaction or host-only session cookie and request protections |

Keep the issuer stable. Configure the management origin independently for
each deployment and pin it in each client profile. Start on loopback or a
protected upstream. Operators may route management through a dedicated public
HTTPS host, a restricted network, or both. Route by an explicit allowlist at
the proxy. Reject unexpected hosts and ignore untrusted forwarded headers.
Expose no management routes on the issuer. A distinct hostname alone cannot
enforce this boundary, as [Keycloak's deployment guidance](https://www.keycloak.org/server/hostname)
also illustrates.

Use the same application grants and permission evaluator on every route.
The exact management resource remains `ISSUER/management` independent of
the service address. Use a single audience per access token, following
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html). The API verifies
issuer, signature, token use, time, audience, scopes, client, subject, live
grant and organization. The operation checks current authority on its actual
target, including inside the write transaction. A dependency outage denies
the affected operation with a retryable availability error. It grants no
access and erases no unrelated session.

Keep the management listener a server and native client interface. Reject
browser-origin requests under the current [bearer rule](../internal/management/bearer.go).
Accept neither browser session authentication nor ID Tokens. No cross-origin
browser grant is required. Customer web systems can run their own confidential
backend using exactly the same profile as the portal.

## First installation and client registration

1. The operator initializes the core database and provisions the first
   administrator through the [existing protected bootstrap](administration.md#first-time-setup).
   Recovery and upgrade must work even when all HTTP services are down.
2. Register each requested client using the same protected registration
   operation. Supply its type, display name, exact redirects, allowed resource,
   renewal policy and any explicit consent policy. Do not select clients by
   name. Return the assigned ID. Write generated secrets once to a protected
   destination. The issuer retains its verifier. A repeat using the same
   registration reference checks the stored settings and reports drift.
   Never recreate a client or rotate a secret on process startup.
3. Configure the issuer and management addresses in the CLI or backend.
   Initialize the BFF database separately if deploying the portal. The UI
   needs only relative routes and public branding. Verify TLS, issuer
   discovery, callback registration, database version and management
   connectivity before accepting traffic.
4. The first administrator signs in normally. Call `GET /api/v1/me` using
   the Member access token. Return the current Member and organization,
   permitted management context and operation hints. Reject a Member without
   management authority. A client registration never grants a role.

| Client profile | Registration and exchange | Renewal |
| --- | --- | --- |
| Portal BFF or customer web backend | Protected confidential Member client, exact HTTPS callback, `client_secret_basic`, Authorization Code with S256 PKCE, state and nonce | Opt in to session-bound rotating refresh, omit `offline_access` |
| Management CLI or equivalent native client | Protected public Member client, system browser, S256 PKCE, `http://127.0.0.1:{port}/memberid/callback` with only the port variable | Short-lived access token, repeat sign-in on expiry |
| Application backend | Eligible confidential registration with explicit Client Credentials opt-in and separate organization grants | Request a fresh resource-specific token, no Member or refresh grant |

Use `scope=openid memberid.management` and `resource=ISSUER/management` for
interactive administration. Preserve the operator-controlled eligibility to
request management access. A customer can register on the same terms. Neither
public self-registration nor a hard-coded portal client ID can enable it.
Keep existing application-only management operations under their own explicit
assignments. The portal must never use them as a fallback.

For an existing portal, inspect the registration, redirects, ownership and
secret delivery before cutover. Reuse an eligible registration by explicit
operator update or provision a replacement if its immutable settings conflict.
Never silently promote every system client. An old cookie and profile-only
grant cannot authorize the new BFF. Require one new code flow, reusing eligible
SSO where possible. Retain unrelated SSO, credentials and application grants.

The client profiles follow [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html),
[RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)
and [RFC 10017 §6.1](https://www.rfc-editor.org/rfc/rfc10017.html#section-6.1).

## Browser session and operations

The browser sends a session cookie to the BFF. Only the BFF presents the
Member's bearer token to management. The BFF uses an explicit operation map
and a fixed upstream. Reject arbitrary URLs, caller-supplied authorization
headers, redirects and undeclared methods. Forward approved input, the
operation's concurrency and confirmation headers, and a correlation ID.
Return only the fields needed by that browser operation.

| Browser action | BFF contract | Authoritative action |
| --- | --- | --- |
| Sign in | `GET /auth/login`, `GET /auth/callback` | Discover the configured issuer, complete a single-use code flow and check management `/me` before establishing the session |
| Open or resume a page | `GET /bff/v1/session` | Check local deadlines and current authority through `/me`. Return actor, CSRF value and server deadlines with no bearer credentials |
| Report foreground activity | `POST /bff/v1/session/activity` | Check live authority and update only the local idle deadline under the session lock |
| List eligible identities | `GET /bff/v1/identities` | Management `GET /api/v1/me/identities` applies existing shared-phone eligibility rules |
| Switch Member | `POST /bff/v1/identity-switch` | Start a new code flow for the selected Member. Verify both contexts as described below |
| Link a personal account | `POST /bff/v1/account-link` | Fresh authentication for the same Member, then navigate to issuer self-service. The issuer verifies binding proof |
| Edit directory grants | Typed `/bff/v1/organizations/{organizationId}/directory-grants` operations | SDK calls the matching [management operations](directory-access-design.md#administration) |
| Sign out locally | `POST /bff/v1/logout` | Invalidate local session and CSRF immediately. Revoke its own grant and preserve other sign-ins |

Use a 12-minute, single-use login transaction. Bind the verifier, state, nonce,
issuer, callback, browser and a validated local return path. Check signature,
issuer, audience, nonce, token binding where provided, subject and signed
`auth_time`. Use a separate short-lived `SameSite=Lax` correlation cookie
for the cross-site top-level GET callback. Use a random opaque, host-only
`__Host-` session cookie with Secure, HttpOnly, SameSite=Strict, Path=/ and
no Domain. Test redirects across unrelated sites. Keep browser credentials,
OAuth responses and protected data out of caches, logs and URLs after callback.
Require an exact Origin and a session-bound CSRF header for every browser
mutation. Keep the existing stale-tab protection on protected reads.

Store session lookup hashes, encrypted OAuth credentials, original authentication
time, deadlines, CSRF binding and refresh state in the BFF database. Keep keys
outside it. Serialize refresh per grant across replicas. Mark a rotation in
progress durably before sending it. A lost response or crash with uncertain
completion requires a new authorization. Never replay a possibly consumed
refresh token. Preserve the [current session limits](web-sessions.md) of four
hours of idle time and 24 hours from original authentication, capped by the
actual grant. Use `max_age=14400` for ordinary sign-in. Background polling
cannot prolong the session. On expiry of a bearer token renew only for
foreground use or require authorization before showing protected data.

**Identity switching.** Retain the initiating session and selected Member in
the login transaction. Use `login_hint` and `prompt=none` only when permitted.
Expose a non-authorizing source grant reference to its own client through
`/me`. Call `POST /api/v1/me/identity-switch-checks` with the new Member
access token and that reference. The management service resolves both grants,
checks the same client, eligible source and target administrators, original
SSO session and phone factor, and rejects mismatches without disclosing other
grants. A reference never authenticates a caller. The BFF also verifies the
requested subject and unchanged initiating session. Atomically replace only
that session, rotate CSRF and clear prior views across tabs. Preserve the
original absolute deadline. Failure leaves the previous valid session intact.

**Sensitive changes.** Retain the [five-minute rule](management-api.md#recent-authentication)
and [RFC 9470 challenge](https://www.rfc-editor.org/rfc/rfc9470.html#section-3).
On `insufficient_user_authentication`, obtain fresh authentication, verify the
same Member, organization and target, and show the action again for review.
Refresh never resets authentication age. Keep pending action references local
to the relying party. Never replay a write after login, timeout or conflict.
Handle loss of authority separately from an unavailable service. Shield old
data during an outage and allow a fresh read without resubmitting a mutation.

**Logout.** Allow local logout with a valid local session and CSRF even after
the administrator loses access. If revocation cannot be confirmed, retain only
the protected, bounded revocation work needed for retry. Do not claim global
logout. Support [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)
where configured. Verify issuer, client, signature, event, time and replay
before invalidating matching sessions. The management API still checks live
authority independently of notification delivery.

## Contract and UI decisions

Design [three OpenAPI 3.1.2 contracts](api-contracts.md) first. Serve a self-hosted Swagger UI
and JSON contract per interface under its own access policy. Disable external
validation, credential persistence and interactive submissions in production
using the [Swagger UI settings](https://swagger.io/docs/open-source-tools/swagger-ui/usage/configuration/).
Keep OIDC discovery and SCIM capability discovery authoritative for protocols.

| Surface | Design and implementation |
| --- | --- |
| Management | One `/api/v1` REST contract. Map every existing `/api` and `/v1` operation to a target, caller, authorization rule and acceptance test using the [operation catalog](management-operation-catalog.md) |
| BFF | Own versioned browser contract and explicit operation mapping. Share schemas only where meaning and exposure match. Generate TypeScript types with [openapi-typescript](https://openapi-ts.dev/introduction) and call with [openapi-fetch](https://openapi-ts.dev/openapi-fetch/) |
| SCIM | Dedicated `/scim/v2` protocol profile, discovery, errors and media type. Preserve SCIM field names |

Use Go `net/http` and evaluate [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen/releases/tag/v2.9.0)
for typed handlers and transport. Audit supported versions and licenses before
adoption. Check missing versus null, exact field casing, unknown and duplicate
fields, union schemas, SCIM URIs, response headers, status codes and request
limits against real HTTP. Keep the existing strict management request decoder
where generation cannot express a rule. Validate authorization in domain code.
Check route coverage in both directions in CI. A generated client compiling
alone does not demonstrate parity.

Use [Problem Details](https://www.rfc-editor.org/rfc/rfc9457.html) for new
management and BFF errors with a stable code and request ID. Preserve bearer
challenges and protocol errors. Use the existing `expectedRevision` convention
and HTTP 409 for conflicting writes. Keep idempotency receipts and impact
confirmations for operations that define them. Both CLIs use Cobra. Keep
the operator CLI independent of HTTP. Restrict any management CLI raw request
command to the configured origin and documented contract.

Use React, TypeScript, Vite and [Ant Design 6](https://ant.design/docs/react/migration-v6-cn/)
for the portal with one root ConfigProvider. Share brand assets, semantic color,
type and focus tokens with the issuer at build time or through operator-supplied
public settings. Keep issuer pages independently renderable when the portal is
absent. No runtime theme service or dependency on the portal bundle. Check
[WCAG 2.2 AA](https://www.w3.org/TR/WCAG22/) contrast, keyboard focus, reflow,
announcements and stable forms during session checks. Defer ProComponents
until repeated table workflows justify it.

## Delivery and release checks

1. **Baseline.** [Map both listeners and browser-only behavior](management-operation-map.md). Resolve
   collisions such as `POST /api/organizations` and `POST /v1/organizations`
   by comparing semantics, status codes, receipts and permission checks.
   Include provider checks, account linking, identity switching, confirmation
   and operator-only recovery. Cover a complete grant review as the first
   contract and generation test.
2. **Management.** Implement the canonical operations, internal SDK, operator
   setup and workstation client. Exercise a separately registered customer
   client from published contracts only. Compare the same Member's target,
   result, denial and audit attribution across clients. Keep the authenticated
   client ID distinct from the Member performing the action.
3. **Directory.** Deliver the [grant migration and SCIM profile](directory-access-design.md)
   with CLI remediation available before changing live access. Exercise
   organization isolation, revocation and concurrent enrollment changes.
4. **Portal.** Connect the independent BFF and static build. Replace each
   browser workflow with the documented API equivalent. Verify ordinary and
   sensitive changes, two tabs, switch failure, token rotation across two
   replicas, grant loss, logout and dependency outages. Confirm the BFF runs
   with no core database credentials, installation keys or private imports.
5. **Cutover.** Keep each intermediate change usable. Switch both clients and
   retire superseded routes together once parity is demonstrated. Publish a
   breaking-change guide with replacement paths, commands, settings and
   session effects. Test independent builds, a portal-free installation,
   populated upgrades, aligned backup recovery and full HTTPS acceptance.

Use the [same migration and release rules](database-upgrades.md#schema-version-policy)
with independent counters and checksums for core and BFF. A fresh BFF database
starts at its own baseline. Pin compatible component versions in one release
manifest. Upgrades are explicit and forward-only. Stop writes, verify both
sets and migrate each separately. Never imply a cross-database transaction.
Keep traffic closed on partial failure. Recover matched database, settings,
keys and binaries from the supported backup version. Reconcile revocations
and uncertain refresh state before resuming. Require reauthorization for
affected sessions when continuity cannot be proven.
